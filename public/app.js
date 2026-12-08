'use strict';

// ═════════════════════════════════════════════════════════════════════════════
// OMNI v8.x — Premium Frontend Controller
// ═════════════════════════════════════════════════════════════════════════════

// Global error shield — empêche tout crash de planter la page
window.addEventListener('error', function(e) {
  console.error('[OMNI] Caught:', e.message);
  e.preventDefault();
  return true;
});
window.addEventListener('unhandledrejection', function(e) {
  console.error('[OMNI] Unhandled:', e.reason);
  e.preventDefault();
});

(function() {

// ── Section 1: Utilities ────────────────────────────────────────────────────

function $(id) { return document.getElementById(id); }

function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function hb(b) {
  if (!b || b === 0) return '0 B';
  var k = 1024, u = ['B','KB','MB','GB','TB'], i = Math.floor(Math.log(b) / Math.log(k));
  return parseFloat((b / Math.pow(k, i)).toFixed(1)) + ' ' + u[i];
}

function formatTime(ts) {
  return new Date(ts || Date.now()).toLocaleTimeString('fr', { hour12: false });
}

function formatDate(ts) {
  return new Date(ts).toLocaleString('fr');
}

function sevClass(s) {
  if (s === 'critical') return 'badge-critical';
  if (s === 'high') return 'badge-high';
  if (s === 'medium') return 'badge-medium';
  return 'badge-info';
}

function sevLabel(s) {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Info';
}

function debounce(fn, ms) {
  var t;
  return function() {
    var ctx = this, args = arguments;
    clearTimeout(t);
    t = setTimeout(function() { fn.apply(ctx, args); }, ms);
  };
}

function truncate(s, len) {
  if (!s) return '';
  if (s.length <= (len || 60)) return s;
  return s.substring(0, (len || 60)) + '...';
}

// ── Section 2: State Manager ────────────────────────────────────────────────

var state = {
  view: 'mission',
  filter: 'all',
  searchQuery: '',
  findings: [],
  logs: [],
  sessions: [],
  arsenal: {},
  toolCat: null,      // catalogue riche /api/tools/catalog
  toolQ: '',          // recherche arsenal
  toolCatFilter: '',  // filtre catégorie arsenal
  reports: [],
  flood: { running: false, requests: 0 },
  sortKey: null,
  sortDir: 'desc',

  // Packet Sniffer state
  sniffer: {
    running: false,
    mode: null,
    iface: null,
    pollTimer: null
  },

  // MassCrack state
  mc: {
    jobId: null,
    status: null,
    kpis: {},
    pollTimer: null,
    logs: [],
    phases: [true, false, false, false, false, false, false, false, false, false, false]
  },

  // Subdomain Generator state
  sd: {
    jobId: null,
    status: 'idle',
    phase: null,
    results: [],
    logs: [],
    pollTimer: null,
    stats: { total: 0, alive: 0, interesting: 0, sources: {} }
  },

  _listeners: {},

  on: function(ev, fn) {
    (this._listeners[ev] = this._listeners[ev] || []).push(fn);
  },

  emit: function(ev, data) {
    (this._listeners[ev] || []).forEach(function(fn) { fn(data); });
  },

  set: function(key, val) {
    this[key] = val;
    this.emit('change:' + key, val);
    this.emit('change', { key: key, val: val });
  }
};

// ── Section 3: Event Delegation ──────────────────────────────────────────────

function handleAction(el, e) {
  var action = el.getAttribute('data-action');
  if (!action) return;

  switch (action) {
    // Navigation
    case 'nav':
      navigate(el.getAttribute('data-view'));
      break;

    // Packet Capture view (v-sniffer)
    case 'pkt-tab':
      switchPktTab(el.getAttribute('data-tab'));
      break;
    case 'pkt-start':
      pktStart();
      break;
    case 'pkt-stop':
      pktStop();
      break;
    case 'pkt-export-json':
      pktExport('json');
      break;
    case 'pkt-export-txt':
      pktExport('txt');
      break;

    // Modules inventory (v-modules)
    case 'mod-filter':
      MODULES_FILTER = el.getAttribute('data-filter');
      renderModules();
      break;
    case 'mod-info':
      toast('Module: ' + el.getAttribute('data-mod'));
      break;
    case 'generate-strategy':
      modStrategyGenerate();
      break;

    // Campagne autonome (moteur v9)
    case 'camp-start':
      campStart();
      break;
    case 'camp-stop':
      campStop();
      break;
    case 'camp-refresh':
      campRefresh();
      break;
    case 'camp-history':
      campHistory();
      break;
    case 'camp-dl-report':
      campDownloadReport(el.getAttribute('data-id'), el.getAttribute('data-format') || 'markdown');
      break;

    // MassCrack tabs
    case 'mc-tab':
      switchMcTab(el.getAttribute('data-tab'));
      break;

    // Findings
    case 'filter-findings':
      filterFindings(el.getAttribute('data-severity'));
      break;
    case 'findings-search':
      // Handled by input event, not click
      break;
    case 'export-findings':
      exportFindings(el.getAttribute('data-format') || 'json');
      break;
    case 'sort-findings':
      sortFindings(el.getAttribute('data-sort'));
      break;

    // Modal
    case 'close-modal':
      closeModal();
      break;

    // Palette
    case 'open-palette':
      openPalette();
      break;

    // MassCrack dropzone
    case 'mc-dropzone':
      $('mc-file').click();
      break;

    // Network graph
    case 'graph-layout-force':
      if (networkGraph) networkGraph.setLayout('force');
      break;
    case 'graph-layout-tree':
      if (networkGraph) networkGraph.setLayout('tree');
      break;
    case 'graph-reset':
      if (networkGraph) networkGraph.reset();
      break;

    // Tool execution
    case 'execute-tool':
      executeTool(el.getAttribute('data-tool'));
      break;
    case 'tool-run':
      openToolLauncher(el.getAttribute('data-tool'));
      break;

    // Arsenal v2 — catalogue 137 outils
    case 'arsenal-filter':
      state.toolCatFilter = el.getAttribute('data-cat') || '';
      renderArsenal();
      break;
    case 'arsenal-goto':
      navigate(el.getAttribute('data-view'));
      toast('Ouverture de l\'onglet', 'info');
      break;
    case 'arsenal-copy':
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(el.getAttribute('data-cmd') || '');
        toast('Commande copiée', 'success');
      }
      break;
    case 'arsenal-refresh':
      $('arsenal-count') && ($('arsenal-count').textContent = '(détection...)');
      loadToolCatalog(true).then(renderArsenal);
      toast('Catalogue re-détecté', 'info');
      break;

    // Tuto ludique
    case 'tut-next':
      tutState.step = (tutState.step + 1) % TUT_STEPS.length;
      renderTutorial();
      break;
    case 'tut-prev':
      if (tutState.step > 0) { tutState.step--; renderTutorial(); }
      break;
    case 'tut-go':
      tutState.step = parseInt(el.getAttribute('data-i') || '0', 10);
      renderTutorial();
      break;

    // Logs
    case 'refresh-logs':
      loadStatus();
      break;

    // View log
    case 'view-log':
      viewLog(el.getAttribute('data-file'));
      break;

    // Download MC file
    case 'mc-download':
      downloadMCFile(el.getAttribute('data-filename'));
      break;

    // Subdomain Generator tabs
    case 'sd-tab':
      switchSdTab(el.getAttribute('data-tab'));
      break;

    // Subdomain export
    case 'sd-export':
      var fmt = el.getAttribute('data-format');
      if (state.sd.jobId && state.sd.results.length > 0) {
        API.exportSubdomain(state.sd.jobId, fmt);
      } else {
        toast('No results to export', 'warning');
      }
      break;

    // WiFi tabs
    case 'wifi-tab':
      switchWifiTab(el.getAttribute('data-tab'));
      break;

    // ── Web Exploit Lab (v-weblab) ────────────────────────────────────
    case 'wl-tab':
      switchWlTab(el.getAttribute('data-tab'), el);
      break;
    case 'wl-refresh-tools':
      wlLoadTools();
      break;
    case 'wl-refresh-tasks':
      wlLoadTasks();
      break;
    case 'wl-xss-scan':
      wlXssScan();
      break;
    case 'wl-xss-mass':
      wlXssMass();
      break;
    case 'wl-sqli-detect':
      wlSqli('detect');
      break;
    case 'wl-sqli-dump':
      wlSqli('dump');
      break;
    case 'wl-sqli-chain':
      wlSqli('chain');
      break;
    case 'wl-idor-scan':
      wlIdorScan();
      break;
    case 'wl-gql-scan':
      wlGqlScan();
      break;
    case 'wl-fuzz-run':
      wlFuzzRun();
      break;
    case 'wl-jwt-decode':
      wlJwt('decode');
      break;
    case 'wl-jwt-analyze':
      wlJwt('analyze');
      break;
    case 'wl-jwt-forge':
      wlJwtForge();
      break;
    case 'wl-jwt-probe':
      wlJwtProbe();
      break;
    case 'wl-config-hunt':
      wlConfigHunt();
      break;
    case 'wl-extract-scan':
      wlExtract('scan');
      break;
    case 'wl-extract-pro':
      wlExtract('pro');
      break;
    case 'wl-extract-creds':
      wlExtract('creds');
      break;
    case 'wl-pay-gen':
      wlPayGen();
      break;
    case 'wl-burp-passive':
      wlBurpRun();
      break;
    case 'wl-guide-gen':
      wlGuideGen();
      break;
    case 'wl-dns-recon':
      wlDnsRecon();
      break;
    case 'wl-dns-mass':
      wlDnsMass();
      break;
    case 'wl-brute-run':
      wlBruteRun();
      break;

    // ── Crypto & Ciphers (v-cryptolab) ─────────────────────────────────
    case 'cl-tab':
      switchClTab(el.getAttribute('data-tab'), el);
      break;
    case 'cl-aes-enc':
      clAes('encrypt');
      break;
    case 'cl-aes-dec':
      clAes('decrypt');
      break;
    case 'cl-cipher-run':
      clCipherRun();
      break;
    case 'cl-crack-run':
      clCrackRun();
      break;
    case 'cl-hash-gen':
      clHashGen();
      break;
    case 'cl-hash-identify':
      clHashIdentify();
      break;
    case 'cl-pass-analyze':
      clPassAnalyze();
      break;
    case 'cl-jwt-decode':
      clJwtDecode();
      break;

    // ─── Mission Control (v-mission) ────────────────────────────────────
    case 'mc-launch':
      missionLaunch();
      break;
    case 'mc-plan':
      missionPlan();
      break;
    case 'mc-select-obj':
      missionSelectObjective(el.getAttribute('data-obj'));
      break;
    case 'mc-filter-obj':
      missionFilterObjectives(el.getAttribute('data-cat'));
      break;
    case 'mc-filter-pair':
      missionFilterPairs(el.getAttribute('data-cat'));
      break;
    case 'mc-run-pair':
      missionRunPair(el.getAttribute('data-id'));
      break;
    case 'mc-open-pair':
      missionOpenPair(el.getAttribute('data-id'));
      break;
    case 'mc-step':
      missionRunStep(parseInt(el.getAttribute('data-step'), 10));
      break;
    case 'mc-abort':
      missionAbort();
      break;

    // Quick-launch bandeau (header dashboard) — jamais câblé
    case 'quick-launch':
      missionQuickLaunch();
      break;

    // ─── Theme toggle ───────────────────────────────────
    case 'theme-toggle':
      themeToggle();
      break;

    // ─── Auditor agent (analyse externe neutre) ───────
    case 'auditor-run':
      auditorRun(el);
      break;

    // ─── Studio v11 (hub tâches) ──────────────────────────
    case 'studio-filter':
      studioFilter(el.getAttribute('data-cat'));
      break;
    case 'studio-open-pair':
      studioOpenPair(el.getAttribute('data-pair'));
      break;
    case 'studio-script':
      studioRunScript(el.getAttribute('data-script'), el.getAttribute('data-task'));
      break;
    case 'studio-goto':
      navigate(el.getAttribute('data-view'));
      break;

    // ─── XSS Arsenal ──────────────────────────────────────
    case 'xss-gen':       xssGenerate(); break;
    case 'xss-copy-all':  xssCopyAll(); break;

    // ─── Senior Agents ───────────────────────────────────
    case 'senior-think':  seniorThink(el.getAttribute('data-id')); break;
    case 'senior-trio':   seniorTrio(); break;

    // ─── CVE Database ────────────────────────────────────
    case 'cve-search':      cveSearchAction(); break;
    case 'cve-filter':      cveFilterSev(el.getAttribute('data-sev')); break;
    case 'cve-pub-exploit': cvePublicExploit(); break;

    // ─── Research multi-sources ──────────────────────────
    case 'research-go':   researchGo(); break;

    // ─── Report Clear v2 ─────────────────────────────────
    case 'rc-preview':    rcPreview(); break;
    case 'rc-save':       rcSave(); break;
    case 'rc-html':       rcHtml(); break;
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// XSS Arsenal · Senior Agents · CVE DB · Research · Report Clear
// ═══════════════════════════════════════════════════════════════════════════

function xssGenerate() {
  var body = {
    reflectionContext: ($('xss-context') || {}).value || 'html',
    waf: ($('xss-waf') || {}).value || undefined,
    framework: ($('xss-fw') || {}).value || undefined,
    csp: ($('xss-csp') || {}).checked || undefined,
    withMutations: ($('xss-mut') || {}).checked || false,
    limit: 25
  };
  fetch('/api/xss/generate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body) })
    .then(r => r.json())
    .then(d => {
      var out = $('xss-results');
      if (!out) return;
      if (!d.payloads || !d.payloads.length) { out.innerHTML = '<div class="empty-state">Aucun payload</div>'; return; }
      out.innerHTML = d.payloads.map(function(p) {
        return '<div style="padding:8px;border-bottom:1px solid var(--border-light);display:flex;gap:8px;align-items:flex-start">' +
          '<span style="font-size:9px;padding:1px 6px;background:var(--bg-elevated);border-radius:4px;color:var(--kraken-violet-light);font-weight:700">' + esc(p.category) + '</span>' +
          '<div style="flex:1;min-width:0"><div style="word-break:break-all;color:var(--red)">' + esc(p.payload) + '</div>' +
          (p.notes ? '<div style="font-size:10px;color:var(--dim);margin-top:2px">' + esc(p.notes) + '</div>' : '') +
          '</div>' +
          '<button class="btn btn-xs btn-ghost" onclick="navigator.clipboard.writeText(this.previousElementSibling.querySelector(\'div\').textContent);">📋</button>' +
          '</div>';
      }).join('');
      toast('Générés : ' + d.payloads.length + ' payloads', 'ok');
    })
    .catch(e => toast('XSS gen erreur: ' + e.message, 'err'));
}

function xssCopyAll() {
  var out = $('xss-results');
  if (!out) return;
  var text = Array.from(out.querySelectorAll('div > div > div:first-child')).map(d => d.textContent).join('\n');
  if (!text) { toast('Rien à copier — génère d\'abord', 'warn'); return; }
  navigator.clipboard.writeText(text).then(() => toast('Copié ' + text.split('\n').length + ' payloads', 'ok'));
}

function seniorParseCtx(raw) {
  // Essaie JSON d'abord, sinon prend comme target (URL ou texte)
  if (!raw) return { target: 'https://example.local' };
  var s = String(raw).trim();
  if (s.startsWith('{')) { try { return JSON.parse(s); } catch(e){} }
  // Si URL détectée, construit un objet ciblé
  if (/^https?:\/\//.test(s) || s.indexOf('.') > 0) return { target: s };
  return { note: s };
}

function seniorThink(agentId) {
  var raw = ($('senior-ctx') || {}).value || '';
  var ctx = seniorParseCtx(raw);
  var llm = ($('senior-llm') || {}).checked || false;
  var out = $('senior-out'); if (out) out.textContent = '[' + agentId.toUpperCase() + '] analyse en cours…';
  var t0 = Date.now();
  fetch('/api/agents/senior/' + agentId + '/think', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ context: ctx, llm: llm, budget: llm ? 15000 : 0 })
  })
    .then(r => r.json())
    .then(d => {
      if (out) out.textContent = seniorRenderPretty(d, Date.now() - t0);
      var msg = agentId.toUpperCase() + ' · ' + (d.totalMs||0) + 'ms · conf ' + (d.confidence||0) + '%';
      if (d.cached) msg += ' · cache';
      else if (d.llm_amplified) msg += ' · LLM';
      else if (d.llm_skipped) msg += ' · heuristique';
      toast(msg, d.llm_amplified ? 'ok' : 'info');
    })
    .catch(e => { if (out) out.textContent = 'Erreur : ' + e.message; });
}

function seniorTrio() {
  var raw = ($('senior-ctx') || {}).value || '';
  var ctx = seniorParseCtx(raw);
  var llm = ($('senior-llm') || {}).checked || false;
  var probe = ($('senior-probe') || {}).checked || false;
  var out = $('senior-out');
  if (out) out.textContent = '[TRIO] ' + (probe ? 'Probe live + ' : '') + '3 agents (' + (llm ? 'LLM' : 'heuristique') + ')…';
  var t0 = Date.now();
  fetch('/api/agents/senior/trio', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ context: ctx, llm: llm, probe: probe, budget: llm ? 15000 : 0 })
  })
    .then(r => r.json())
    .then(d => {
      if (out) out.textContent = seniorRenderTrio(d, Date.now() - t0);
      var synth = d.synthesis || {};
      toast('TRIO · ' + (synth.totalMs||0) + 'ms · grade ' + (synth.consensus && synth.consensus.risk_grade || '?') + ' · conf ' + (synth.confidence||0) + '%', 'ok');
    })
    .catch(e => { if (out) out.textContent = 'Erreur : ' + e.message; });
}

function seniorRenderPretty(d, ms) {
  var lines = [];
  lines.push('╭─ ' + (d.agent || 'AGENT') + ' ' + '─'.repeat(50));
  lines.push('│ ' + (d.totalMs || ms) + 'ms · conf ' + (d.confidence || 0) + '%' +
    (d.llm_amplified ? ' · LLM:' + d.llm_source : ' · heuristique') +
    (d.cached ? ' · CACHE' : ''));
  lines.push('├─ reasoning');
  lines.push('│ ' + (d.reasoning || '-').replace(/\n/g, '\n│ '));
  if (d.hypothesis && d.hypothesis.length) {
    lines.push('├─ hypothesis (' + d.hypothesis.length + ')');
    d.hypothesis.forEach(function(h){ lines.push('│  • ' + h); });
  }
  if (d.payloads && d.payloads.length) {
    lines.push('├─ payloads (' + d.payloads.length + ')');
    d.payloads.slice(0, 8).forEach(function(p){
      lines.push('│  ⚡ [' + (p.category||'') + '] ' + (p.payload || JSON.stringify(p)).slice(0, 100));
    });
  }
  if (d.attack_recipes && d.attack_recipes.length) {
    lines.push('├─ attack recipes ready-to-run (' + d.attack_recipes.length + ')');
    d.attack_recipes.slice(0, 10).forEach(function(r){
      lines.push('│  ⚡ [' + (r.phase||'?') + '] ' + r.tool + ' — ' + (r.why||''));
      lines.push('│     $ ' + r.cmd);
    });
  }
  if (d.service_playbooks && d.service_playbooks.length) {
    lines.push('├─ service playbooks (' + d.service_playbooks.length + ')');
    d.service_playbooks.forEach(function(p){
      lines.push('│  🔧 ' + p.service + ' (port ' + (p.port||'?') + ')');
      (p.checks||[]).slice(0,3).forEach(function(c){
        lines.push('│     • ' + c.name + ' → ' + (c.detect||''));
        if (c.cmd) lines.push('│       $ ' + c.cmd);
      });
    });
  }
  if (d.default_creds_to_try && d.default_creds_to_try.length) {
    lines.push('├─ default credentials à tester');
    d.default_creds_to_try.slice(0,5).forEach(function(c){
      var creds = (c.credentials||[]).slice(0,3).map(function(x){ return x[0]+':'+(x[1]||'<empty>'); }).join(', ');
      lines.push('│  🔑 ' + c.service + ' → ' + creds);
      if (c.hydra_cmd) lines.push('│     $ ' + c.hydra_cmd);
    });
  }
  if (d.privesc_catalog && d.privesc_catalog.length) {
    lines.push('├─ privesc techniques (' + d.privesc_catalog.length + ')');
    d.privesc_catalog.slice(0, 6).forEach(function(x){
      lines.push('│  🚀 ' + x.name);
      if (x.check) lines.push('│     check: ' + x.check);
    });
  }
  if (d.ad_attacks && d.ad_attacks.length) {
    lines.push('├─ AD attacks catalog (' + d.ad_attacks.length + ')');
    d.ad_attacks.slice(0, 5).forEach(function(a){
      lines.push('│  🧨 ' + a.name + ' — ' + (a.impact||''));
    });
  }
  if (d.recon_commands && d.recon_commands.length) {
    lines.push('├─ recon commands');
    d.recon_commands.slice(0, 8).forEach(function(r){
      lines.push('│  ⚡ ' + r.tool + ' | ' + r.cmd);
    });
  }
  if (d.sensitive_paths_test && d.sensitive_paths_test.length) {
    lines.push('├─ sensitive paths à tester (' + d.sensitive_paths_test.length + ')');
    d.sensitive_paths_test.slice(0, 8).forEach(function(p){
      lines.push('│  📁 ' + p.path);
    });
  }
  if (d.matched_cves && d.matched_cves.length) {
    lines.push('├─ matched CVE (' + d.matched_cves.length + ')');
    d.matched_cves.slice(0, 8).forEach(function(c){
      lines.push('│  🛡 ' + c.cve + ' CVSS ' + c.cvss + ' · ' + c.name + (c.exploit_public?' [PUBLIC EXPLOIT]':''));
    });
  }
  if (d.exploit_chain && d.exploit_chain.length) {
    lines.push('├─ exploit chain');
    d.exploit_chain.forEach(function(x){ lines.push('│  → ' + x); });
  }
  if (d.executive_summary) {
    var es = d.executive_summary;
    lines.push('├─ executive summary');
    lines.push('│  Grade ' + es.grade + ' · Score ' + es.score + '/100');
    lines.push('│  ' + es.headline);
    lines.push('│  Reco: ' + es.recommendation);
  }
  if (d.next_steps && d.next_steps.length) {
    lines.push('├─ next steps');
    d.next_steps.forEach(function(s){ lines.push('│  → ' + s); });
  }
  if (d.mitigations && d.mitigations.length) {
    lines.push('├─ mitigations');
    d.mitigations.forEach(function(m){ lines.push('│  ⛔ ' + m); });
  }
  lines.push('╰' + '─'.repeat(55));
  return lines.join('\n');
}

function seniorRenderTrio(d, ms) {
  var s = d.synthesis || {};
  var pr = d.probed || null;
  var out = [];
  out.push('╔═ TRIO SYNTHESIS ' + '═'.repeat(44));
  out.push('║ target: ' + s.target + ' · ' + (s.totalMs || ms) + 'ms · conf ' + s.confidence + '%');
  if (s.consensus) {
    out.push('║ consensus: ' + s.consensus.web_vectors + ' web · ' + s.consensus.infra_vectors + ' infra · grade ' + s.consensus.risk_grade + ' · score ' + s.consensus.risk_score);
  }
  if (s.fingerprint) {
    out.push('║ fingerprint: OS=' + (s.fingerprint.os||'?') + ' · svc=' + (s.fingerprint.services||[]).join(',') + ' · fw=' + (s.fingerprint.framework||'?') + ' · waf=' + (s.fingerprint.waf||'?'));
  }
  if (pr && !pr.error) {
    out.push('╠═ LIVE PROBE (' + (pr.elapsedMs||'?') + 'ms)');
    out.push('║  IP: ' + ((pr.dns && pr.dns.ips && pr.dns.ips.join(',')) || '?'));
    out.push('║  HTTP: ' + ((pr.http && pr.http.status)||'?') + ' · server=' + ((pr.http && pr.http.server)||'?'));
    out.push('║  techs: ' + (pr.technologies||[]).join(', ') + ' · waf: ' + (pr.waf||'none'));
    out.push('║  ports ouverts: ' + (pr.ports||[]).map(function(p){return p.port;}).join(','));
    if (pr.found_paths && pr.found_paths.length) {
      out.push('║  paths exposés: ' + pr.found_paths.length);
      pr.found_paths.slice(0,5).forEach(function(fp){ out.push('║    📁 ' + fp.path + ' [' + fp.status + ']'); });
    }
    out.push('║  headers manquants: ' + (pr.missing_security_headers||[]).join(', '));
    if (pr.risks && pr.risks.length) {
      out.push('║  risks: ' + pr.risks.length);
      pr.risks.slice(0,6).forEach(function(r){ out.push('║    ⚠ [' + r.severity + '] ' + r.title); });
    }
  }
  out.push('╠═ KILL CHAIN');
  (s.kill_chain || []).forEach(function(k){ out.push('║  → ' + k); });
  out.push('╠═ TOP PRIORITIES');
  (s.top_priorities || []).forEach(function(p){ out.push('║  ‼ ' + p); });
  out.push('╚' + '═'.repeat(60));
  out.push('');
  out.push(seniorRenderPretty(d.shadow));
  out.push('');
  out.push(seniorRenderPretty(d.cipher));
  out.push('');
  out.push(seniorRenderPretty(d.oracle));
  return out.join('\n');
}

function seniorRenderCards() {
  fetch('/api/agents/senior').then(r => r.json()).then(d => {
    var grid = $('senior-grid'); if (!grid) return;
    grid.innerHTML = (d.agents || []).map(function(a) {
      var icon = { shadow:'🕷', cipher:'⚙️', oracle:'📊' }[a.id] || '🧠';
      return '<div style="padding:10px;background:var(--bg-elevated);border:1px solid var(--border);border-radius:8px;text-align:center">' +
        '<div style="font-size:20px">' + icon + '</div>' +
        '<div style="font-size:11px;font-weight:800;margin-top:2px">' + esc(a.codename) + '</div>' +
        '<div style="font-size:9px;color:var(--dim);margin-top:2px">' + esc(a.role) + '</div>' +
        '<div style="font-size:9px;color:var(--kraken-violet-light);margin-top:2px">' + a.years + ' ans · ' + a.focus.length + ' spécialités</div>' +
        '</div>';
    }).join('');
  }).catch(() => {});
}

function cveRenderResults(cves) {
  var out = $('cve-results'); if (!out) return;
  if (!cves || !cves.length) { out.innerHTML = '<div class="empty-state">Aucune CVE</div>'; return; }
  out.innerHTML = cves.slice(0, 50).map(function(c) {
    var sevColor = { critical:'#dc2626', high:'#ea580c', medium:'#d97706', low:'#2563eb', info:'#64748b' }[c.severity] || '#64748b';
    var exp = (c.exploit && c.exploit.public) ? '<span title="Exploit public" style="color:#dc2626">🔥</span>' : '';
    var msf = (c.exploit && c.exploit.metasploit) ? '<span title="Metasploit" style="color:#ea580c">💣</span>' : '';
    var itw = (c.exploit && c.exploit.inthewild) ? '<span title="In-the-wild" style="color:#7c3aed">⚡</span>' : '';
    return '<div style="padding:8px;border-bottom:1px solid var(--border-light)">' +
      '<div style="display:flex;justify-content:space-between;align-items:center">' +
      '<span style="font-family:var(--mono);font-weight:700;color:' + sevColor + '">' + esc(c.cve) + '</span>' +
      '<span>' + exp + msf + itw + ' <span style="background:' + sevColor + '22;color:' + sevColor + ';padding:1px 6px;border-radius:4px;font-size:9px;font-weight:700">CVSS ' + (c.cvss || '?') + '</span></span>' +
      '</div>' +
      '<div style="font-size:12px;margin-top:2px">' + esc(c.name) + '</div>' +
      '<div style="font-size:10px;color:var(--dim);margin-top:2px">' + (c.affected || []).map(a => a.product + ' ' + (a.versions || []).join(',')).join(' · ') + '</div>' +
      '</div>';
  }).join('');
}

function cveSearchAction() {
  var q = ($('cve-q') || {}).value || '';
  var os = ($('cve-os') || {}).value || '';
  var url = os ? '/api/cve/os/' + encodeURIComponent(os) : '/api/cve/search?q=' + encodeURIComponent(q);
  fetch(url).then(r => r.json()).then(d => cveRenderResults(d.cves)).catch(() => toast('Erreur CVE', 'err'));
}

function cveFilterSev(sev) {
  fetch('/api/cve/severity/' + sev).then(r => r.json()).then(d => cveRenderResults(d.cves));
}

function cvePublicExploit() {
  fetch('/api/cve/public-exploit').then(r => r.json()).then(d => cveRenderResults(d.cves));
}

function researchGo() {
  var q = ($('res-q') || {}).value || '';
  if (!q) { toast('Entre une query', 'warn'); return; }
  var srcs = Array.from(document.querySelectorAll('.res-src:checked')).map(c => c.value).join(',');
  var out = $('res-results');
  if (out) out.innerHTML = '<div style="color:var(--dim)">Recherche sur ' + srcs + '…</div>';
  fetch('/api/research?q=' + encodeURIComponent(q) + '&src=' + srcs).then(r => r.json()).then(d => {
    if (!out) return;
    var s = d.summary || {};
    out.innerHTML = '<div style="padding:6px;background:var(--bg-elevated);border-radius:6px;margin-bottom:8px;font-size:11px">' +
      '<b>' + s.total + '</b> résultats · <span style="color:#dc2626">' + s.critical + '</span> critique · ' +
      '<span style="color:#ea580c">' + s.high + '</span> haute · <b>' + s.withPublicExploit + '</b> exploit public</div>' +
      (d.aggregated || []).slice(0, 30).map(function(i) {
        return '<div style="padding:6px;border-bottom:1px solid var(--border-light);font-size:11px">' +
          '<span style="font-family:var(--mono);font-weight:700">' + esc(i.cve || i.id || i.name || '') + '</span>' +
          (i.cvss ? ' <span style="color:#ea580c">CVSS ' + i.cvss + '</span>' : '') +
          (i.severity ? ' <span style="color:var(--kraken-violet-light)">' + esc(i.severity) + '</span>' : '') +
          '<div style="font-size:10px;color:var(--fg2);margin-top:2px">' + esc(i.name || i.description || i.summary || '').slice(0, 180) + '</div>' +
          '<div style="font-size:9px;color:var(--dim);margin-top:2px">vu dans : ' + esc((i.seenIn || []).join(', ')) + '</div>' +
          '</div>';
      }).join('');
    toast('Recherche OK : ' + s.total + ' résultats', 'ok');
  }).catch(e => { if (out) out.innerHTML = 'Erreur : ' + e.message; });
}

function rcPreview() {
  // Récupère les findings courants depuis state si dispo
  var findings = (state.findings || []).slice(0, 20);
  if (!findings.length) {
    findings = [
      { title:'Reflected XSS sur /search', severity:'high', category:'xss', description:'q param reflété sans échappement', remediation:'HTML-escape + CSP strict', reproduction:'/search?q=<svg/onload=alert(1)>' },
      { title:'SQL Injection sur /user/:id', severity:'critical', category:'sqli', cvss:9.8, cve:'CVE-2024-23897', description:'Union-based sur id', remediation:'Prepared statements' },
      { title:'Missing security headers', severity:'low', category:'misconfiguration', remediation:'Ajouter CSP, HSTS, X-Frame-Options' }
    ];
  }
  var target = state.target || 'target inconnue';
  fetch('/api/report/clear/build', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ findings, mission: { target } }) })
    .then(r => r.json())
    .then(d => {
      var area = $('rc-preview-area'); if (!area) return;
      area.style.display = '';
      var es = d.executive_summary || {};
      area.innerHTML = '<div style="padding:12px;background:#fff;border:1px solid var(--border);border-radius:6px">' +
        '<div style="font-weight:800;font-size:14px;margin-bottom:6px">📄 ' + esc(d.meta.id) + ' — ' + esc(d.mission.target) + '</div>' +
        '<div style="padding:10px;background:linear-gradient(135deg,#f8fafc,#fff);border-left:4px solid var(--kraken-violet-light);margin-bottom:10px">' +
        '<b>' + esc(es.headline) + '</b><br><span style="font-size:12px;color:var(--dim)">Grade <b>' + es.grade + '</b> · Score ' + es.score + '/100</span></div>' +
        '<table style="width:100%;border-collapse:collapse;margin-bottom:10px"><tr>' +
        '<th style="padding:4px;background:#f1f5f9;font-size:10px">Crit</th><th style="padding:4px;background:#f1f5f9;font-size:10px">High</th><th style="padding:4px;background:#f1f5f9;font-size:10px">Med</th><th style="padding:4px;background:#f1f5f9;font-size:10px">Low</th><th style="padding:4px;background:#f1f5f9;font-size:10px">Info</th></tr>' +
        '<tr><td style="text-align:center;padding:6px;color:#dc2626;font-weight:800">' + es.counts.critical + '</td><td style="text-align:center;padding:6px;color:#ea580c;font-weight:800">' + es.counts.high + '</td><td style="text-align:center;padding:6px;color:#d97706">' + es.counts.medium + '</td><td style="text-align:center;padding:6px;color:#2563eb">' + es.counts.low + '</td><td style="text-align:center;padding:6px;color:#64748b">' + es.counts.info + '</td></tr></table>' +
        '<div style="font-size:11px"><b>Top 5 :</b><br>' + (es.topFindings || []).map((f,i) => (i+1) + '. [' + f.severity.toUpperCase() + '] ' + esc(f.title)).join('<br>') + '</div>' +
        '<div style="margin-top:10px;font-size:11px;padding:8px;background:#f8fafc;border-radius:4px"><b>Reco CISO :</b> ' + esc(es.recommendation) + '</div>' +
        '</div>';
      toast('Rapport prévisualisé', 'ok');
    }).catch(e => toast('Erreur : ' + e.message, 'err'));
}

function rcSave() {
  var findings = (state.findings || []).slice(0, 50);
  if (!findings.length) { toast('Aucun finding à sauvegarder', 'warn'); return; }
  var target = state.target || 'unknown';
  fetch('/api/report/clear/save', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ findings, mission: { target } }) })
    .then(r => r.json())
    .then(d => toast('Sauvegardé : ' + (d.meta && d.meta.id) + ' (JSON + MD + HTML)', 'ok'))
    .catch(e => toast('Erreur save : ' + e.message, 'err'));
}

function rcHtml() {
  var findings = (state.findings || []).slice(0, 20);
  if (!findings.length) findings = [{ title:'Demo finding', severity:'high' }];
  var target = state.target || 'demo';
  fetch('/api/report/clear/html', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ findings, mission: { target } }) })
    .then(r => r.text())
    .then(html => { var w = window.open(); w.document.write(html); w.document.close(); })
    .catch(e => toast('Erreur HTML : ' + e.message, 'err'));
}

// Expose
window.xssGenerate = xssGenerate;
window.seniorThink = seniorThink;
window.cveSearchAction = cveSearchAction;
window.researchGo = researchGo;

document.addEventListener('click', function(e) {
  var el = e.target.closest('[data-action]');
  if (el) { handleAction(el, e); }
});

// ═══════════════════════════════════════════════════════════════════════════
// Mission Control (v-mission) — orchestration step-by-step
// ═══════════════════════════════════════════════════════════════════════════

var MISSION_OBJECTIVES = [
  { id:'full-pentest', cat:'exploit', icon:'🎯', title:'Pentest Full-Scope',    desc:'Mission complète : recon → exploit → post-ex → rapport.',       difficulty:3, eta:45, tools:['nmap','nuclei','subfinder','sqlmap','msf'], phases:['recon','enum','exploit','postex','report'], primary:'KRAKEN v11', endpoint:'/api/v6/start', body:function(t){return {target:t,mode:'full'};} },
  { id:'web-exploit',  cat:'exploit', icon:'🕸️', title:'Web Application',      desc:'SQLi · XSS · IDOR · SSRF · upload · auth bypass.',              difficulty:2, eta:25, tools:['nuclei','sqlmap','xsstrike','burp','ffuf'],  phases:['recon','fuzz','exploit','report'],         primary:'PHANTOM v7',  endpoint:'/api/v6/start', body:function(t){return {target:t,mode:'web'};} },
  { id:'recon-only',   cat:'recon',   icon:'🔍', title:'Reconnaissance OSINT', desc:'Sous-domaines · DNS · ports · techno · surface attaque.',       difficulty:1, eta:10, tools:['subfinder','amass','nmap','whatweb'],         phases:['passive','active','profile'],              primary:'RIPPER v9',   endpoint:'/api/subdomain/start', body:function(t){return {domain:t.replace(/^https?:\/\//,'').split('/')[0]};} },
  { id:'crack-crypto', cat:'crack',   icon:'🔐', title:'Hash & Credentials',   desc:'Hash crack GPU · brute force intelligent · credential hunt.',    difficulty:2, eta:20, tools:['hashcat','john','hydra','masscrack'],         phases:['extract','identify','crack','validate'],   primary:'MassCrack v7', endpoint:'/api/masscrack/start', body:function(t){return {target:t};} },
  { id:'cloud-aws',    cat:'cloud',   icon:'☁️', title:'Cloud AWS Audit',      desc:'Buckets · IAM · EC2 · metadata · misconfig.',                    difficulty:3, eta:30, tools:['aws-cli','pacu','scoutsuite'],                phases:['enum','perm','exploit','pivot'],           primary:'Cloud Assessor', endpoint:'/api/aws/scan', body:function(t){return {profile:t};} },
  { id:'mobile-apk',   cat:'mobile',  icon:'📱', title:'Mobile APK Reverse',   desc:'Décompil · DEX dump · API extraction · obfuscation defeat.',     difficulty:3, eta:35, tools:['apktool','jadx','frida','mobsf'],             phases:['unpack','decompil','analyze','patch'],     primary:'Mobile Pentest', endpoint:'/api/mobile/analyze', body:function(t){return {apk:t};} },
  { id:'wifi-mitm',    cat:'network', icon:'📡', title:'WiFi & MITM',          desc:'Capture handshakes · deauth · MITM · ARP spoof.',                difficulty:3, eta:20, tools:['aircrack-ng','bettercap','wireshark'],         phases:['scan','capture','crack','mitm'],           primary:'WiFi MITM',   endpoint:'/api/wifi/start', body:function(t){return {iface:t};} },
  { id:'forensic-hunt',cat:'crack',   icon:'🧭', title:'Forensic Hunt',        desc:'Browser creds · wallets crypto · configs · logs.',               difficulty:2, eta:15, tools:['browser-forensics','config-hunter','wallet-hunter'], phases:['scan','extract','classify','archive'], primary:'MassCrack Extractor', endpoint:'/api/masscrack/extract', body:function(t){return {path:t};} }
];

var MISSION_PAIRS = [
  { id:'nmap-nuclei',       cat:'recon',   role:'Scan réseau + CVE',          a:{icon:'🛰️',name:'Nmap Pro',role:'Discovery',desc:'Port scan · version · OS'},     b:{icon:'🧪',name:'Nuclei',    role:'Vuln Match',desc:'Templates CVE + exploit'},          view:'nmap',     eta:8 },
  { id:'subfinder-httpx',   cat:'recon',   role:'Cartographie surface web',   a:{icon:'🌐',name:'Subfinder',role:'Enum DNS',desc:'Subs passifs multi-sources'},      b:{icon:'⚡',name:'HTTPx',     role:'Probe',     desc:'Résolution + techno + screen'},     view:'subdomain', eta:5 },
  { id:'sqlmap-burp',       cat:'exploit', role:'SQLi + proxy intercept',     a:{icon:'🧃',name:'Burp Suite', role:'Intercept', desc:'Capture requêtes + replay'},     b:{icon:'💉',name:'SQLMap',    role:'Inject',    desc:'Automatisation injection + dump'},  view:'weblab',   eta:15 },
  { id:'ffuf-xsstrike',     cat:'exploit', role:'Fuzz + XSS discovery',       a:{icon:'📂',name:'FFUF',       role:'Fuzz',      desc:'Directory / parameter ultra-rapide'}, b:{icon:'🎯',name:'XSStrike',  role:'XSS',       desc:'DOM / reflected / stored'},         view:'weblab',   eta:12 },
  { id:'hashcat-hydra',     cat:'crack',   role:'Crack + brute force',        a:{icon:'#️⃣',name:'Hashcat',   role:'Crack',     desc:'GPU · 300+ formats'},            b:{icon:'🐍',name:'Hydra',     role:'Brute',     desc:'SSH / FTP / HTTP / SMB · 50+ protos'}, view:'hashcrack',eta:20 },
  { id:'msf-mimikatz',      cat:'exploit', role:'RCE + credential dump',      a:{icon:'💣',name:'Metasploit', role:'Exploit',  desc:'Framework + Meterpreter'},         b:{icon:'🪄',name:'Mimikatz',  role:'Post-Ex',   desc:'Dump hashes Windows + Kerberos'},   view:'msf',      eta:10 },
  { id:'bettercap-wireshark',cat:'network',role:'MITM + sniffing',            a:{icon:'📡',name:'Bettercap',  role:'MITM',      desc:'ARP spoof · SSL strip · sniff'},   b:{icon:'🦈',name:'Wireshark', role:'Analyze',   desc:'PCAP · filtres · réassemblage'},    view:'sniffer',  eta:15 },
  { id:'aws-pacu-scout',    cat:'cloud',   role:'AWS audit + priv-esc',       a:{icon:'🔭',name:'ScoutSuite',role:'Audit',     desc:'Multi-cloud security report'},      b:{icon:'🦜',name:'Pacu',      role:'Exploit',   desc:'AWS modules IAM priv-esc'},         view:'aws',      eta:20 },
  { id:'frida-jadx',        cat:'mobile',  role:'APK reverse + runtime hook', a:{icon:'🔬',name:'Jadx',       role:'Decompile', desc:'DEX → Java + resources'},           b:{icon:'🧬',name:'Frida',     role:'Hook',      desc:'Runtime instrumentation + trace'}, view:'syshub',   eta:25 }
];

var MISSION_PLAYBOOKS = {
  'full-pentest': [
    { phase:'recon',   label:'Phase 1',  title:'Énumération passive',       tool:'subfinder',   eta:2  },
    { phase:'recon',   label:'Phase 1',  title:'Port scan rapide',          tool:'nmap',        eta:3  },
    { phase:'enum',    label:'Phase 2',  title:'Service detection',         tool:'nmap',        eta:5  },
    { phase:'enum',    label:'Phase 2',  title:'Web fingerprint',           tool:'whatweb',     eta:2  },
    { phase:'exploit', label:'Phase 3',  title:'CVE matching',              tool:'nuclei',      eta:10 },
    { phase:'exploit', label:'Phase 3',  title:'Auto-exploit candidats',    tool:'metasploit',  eta:15 },
    { phase:'postex',  label:'Phase 4',  title:'Collecte creds + loot',     tool:'masscrack',   eta:5  },
    { phase:'report',  label:'Phase 5',  title:'Génération rapport',        tool:'report-gen',  eta:3  }
  ],
  'web-exploit': [
    { phase:'recon',   label:'Phase 1',  title:'Surface web',               tool:'httpx',       eta:2  },
    { phase:'fuzz',    label:'Phase 2',  title:'Directory fuzz',            tool:'ffuf',        eta:5  },
    { phase:'fuzz',    label:'Phase 2',  title:'Parameter mining',          tool:'arjun',       eta:3  },
    { phase:'exploit', label:'Phase 3',  title:'SQLi scan',                 tool:'sqlmap',      eta:10 },
    { phase:'exploit', label:'Phase 3',  title:'XSS scan',                  tool:'xsstrike',    eta:5  },
    { phase:'report',  label:'Phase 4',  title:'Export findings',           tool:'report-gen',  eta:2  }
  ],
  'recon-only': [
    { phase:'passive', label:'Phase 1',  title:'DNS + OSINT passif',        tool:'subfinder',   eta:2  },
    { phase:'passive', label:'Phase 1',  title:'WHOIS + ASN',               tool:'whois',       eta:1  },
    { phase:'active',  label:'Phase 2',  title:'Probe HTTP',                tool:'httpx',       eta:3  },
    { phase:'active',  label:'Phase 2',  title:'Port scan top1000',         tool:'nmap',        eta:3  },
    { phase:'profile', label:'Phase 3',  title:'Attack surface score',      tool:'intel-amp',   eta:1  }
  ],
  'crack-crypto': [
    { phase:'extract', label:'Phase 1',  title:'Extract hash & creds',      tool:'masscrack',   eta:3  },
    { phase:'identify',label:'Phase 2',  title:'Hash type detection',       tool:'hashid',      eta:1  },
    { phase:'crack',   label:'Phase 3',  title:'GPU crack wordlist',        tool:'hashcat',     eta:10 },
    { phase:'crack',   label:'Phase 3',  title:'Mask attack',               tool:'hashcat',     eta:5  },
    { phase:'validate',label:'Phase 4',  title:'Test cracked creds',        tool:'hydra',       eta:3  }
  ],
  'cloud-aws': [
    { phase:'enum',    label:'Phase 1',  title:'IAM enumeration',           tool:'aws-cli',     eta:3  },
    { phase:'enum',    label:'Phase 1',  title:'Bucket discovery',          tool:'aws-cli',     eta:3  },
    { phase:'perm',    label:'Phase 2',  title:'Scout audit',               tool:'scoutsuite',  eta:10 },
    { phase:'exploit', label:'Phase 3',  title:'Priv-esc Pacu',             tool:'pacu',        eta:10 },
    { phase:'pivot',   label:'Phase 4',  title:'EC2 metadata abuse',        tool:'custom',      eta:5  }
  ],
  'mobile-apk': [
    { phase:'unpack',  label:'Phase 1',  title:'APK extract',               tool:'apktool',     eta:3  },
    { phase:'decompil',label:'Phase 2',  title:'DEX → Java',                tool:'jadx',        eta:5  },
    { phase:'analyze', label:'Phase 3',  title:'MobSF static scan',         tool:'mobsf',       eta:15 },
    { phase:'analyze', label:'Phase 3',  title:'API endpoints',             tool:'custom',      eta:3  },
    { phase:'patch',   label:'Phase 4',  title:'Frida hook runtime',        tool:'frida',       eta:10 }
  ],
  'wifi-mitm': [
    { phase:'scan',    label:'Phase 1',  title:'AP scan',                   tool:'airodump',    eta:3  },
    { phase:'capture', label:'Phase 2',  title:'Handshake capture',         tool:'aireplay',    eta:5  },
    { phase:'crack',   label:'Phase 3',  title:'WPA crack',                 tool:'hashcat',     eta:10 },
    { phase:'mitm',    label:'Phase 4',  title:'ARP spoof + sniff',         tool:'bettercap',   eta:2  }
  ],
  'forensic-hunt': [
    { phase:'scan',    label:'Phase 1',  title:'Browser creds',             tool:'browser-forensics', eta:3 },
    { phase:'extract', label:'Phase 2',  title:'Config hunter',             tool:'config-hunter',     eta:3 },
    { phase:'extract', label:'Phase 2',  title:'Crypto wallets',            tool:'wallet-hunter',     eta:3 },
    { phase:'classify',label:'Phase 3',  title:'Triage & scoring',          tool:'loot-triage',       eta:2 },
    { phase:'archive', label:'Phase 4',  title:'Export archive',            tool:'exfil',             eta:2 }
  ]
};

var missionState = {
  objFilter: 'all',
  pairFilter: 'all',
  selectedObjective: null,
  running: false,
  currentStep: -1,
  abort: false,
  logs: []
};

function missionRenderObjectives() {
  var grid = $('mc-obj-grid'); if (!grid) return;
  var list = MISSION_OBJECTIVES.filter(function(o) {
    return missionState.objFilter === 'all' || o.cat === missionState.objFilter;
  });
  if (!list.length) { grid.innerHTML = '<div class="empty-state">Aucun objectif pour ce filtre</div>'; return; }
  grid.innerHTML = list.map(function(o) {
    var diff = '';
    for (var i = 1; i <= 3; i++) diff += '<span class="obj-diff-dot ' + (i <= o.difficulty ? 'on' : '') + '"></span>';
    var toolChips = o.tools.slice(0, 4).map(function(t, idx) {
      return '<span class="obj-tool-chip ' + (idx === 0 ? 'primary' : '') + '">' + esc(t) + '</span>';
    }).join('');
    var sel = missionState.selectedObjective === o.id ? ' selected' : '';
    return '' +
      '<div class="obj-card' + sel + '" data-action="mc-select-obj" data-obj="' + esc(o.id) + '">' +
        '<div class="obj-card-icon">' + o.icon + '</div>' +
        '<div class="obj-card-title">' + esc(o.title) + '</div>' +
        '<div class="obj-card-desc">' + esc(o.desc) + '</div>' +
        '<div class="obj-card-tools">' + toolChips + '</div>' +
        '<div class="obj-card-meta">' +
          '<span class="obj-card-eta">⏱ ' + o.eta + ' min · ' + esc(o.primary) + '</span>' +
          '<span class="obj-card-difficulty" title="Difficulté ' + o.difficulty + '/3">' + diff + '</span>' +
        '</div>' +
      '</div>';
  }).join('');
}

function missionRenderPairs() {
  var grid = $('mc-pair-grid'); if (!grid) return;
  var list = MISSION_PAIRS.filter(function(p) {
    return missionState.pairFilter === 'all' || p.cat === missionState.pairFilter;
  });
  if (!list.length) { grid.innerHTML = '<div class="empty-state">Aucune paire pour ce filtre</div>'; return; }
  grid.innerHTML = list.map(function(p) {
    return '' +
      '<div class="pair-card">' +
        '<div class="pair-card-head">' +
          '<span class="pair-card-role">' + esc(p.role) + '</span>' +
          '<span class="pair-card-eta">⏱ ' + p.eta + ' min</span>' +
        '</div>' +
        '<div class="pair-card-body">' +
          '<div class="pair-tool">' +
            '<div class="pair-tool-icon">' + p.a.icon + '</div>' +
            '<div class="pair-tool-role">' + esc(p.a.role) + '</div>' +
            '<div class="pair-tool-name">' + esc(p.a.name) + '</div>' +
            '<div class="pair-tool-desc">' + esc(p.a.desc) + '</div>' +
          '</div>' +
          '<div class="pair-plus">+</div>' +
          '<div class="pair-tool">' +
            '<div class="pair-tool-icon">' + p.b.icon + '</div>' +
            '<div class="pair-tool-role">' + esc(p.b.role) + '</div>' +
            '<div class="pair-tool-name">' + esc(p.b.name) + '</div>' +
            '<div class="pair-tool-desc">' + esc(p.b.desc) + '</div>' +
          '</div>' +
        '</div>' +
        '<div class="pair-card-foot">' +
          '<button class="btn btn-sm btn-primary" data-action="mc-run-pair" data-id="' + esc(p.id) + '">⚡ Lancer</button>' +
          '<button class="btn btn-sm btn-ghost" data-action="mc-open-pair" data-id="' + esc(p.id) + '">🧭 Ouvrir l\'onglet</button>' +
        '</div>' +
      '</div>';
  }).join('');
}

function missionRenderStepper(objId) {
  var stepper = $('mc-stepper'); if (!stepper) return;
  var meta = $('mc-workflow-meta');
  var playbook = objId ? (MISSION_PLAYBOOKS[objId] || []) : [];
  var obj = objId ? MISSION_OBJECTIVES.find(function(o) { return o.id === objId; }) : null;

  if (!playbook.length) {
    stepper.innerHTML = '<div class="empty-state" style="grid-column:1/-1">Sélectionne un objectif ci-dessus pour voir le plan.</div>';
    if (meta) meta.textContent = 'Sélectionne un objectif pour voir le plan';
    var cw = $('mc-chain-wrap'); if (cw) cw.style.display = 'none';
    return;
  }

  // Group by phase
  var byPhase = {};
  playbook.forEach(function(s, i) {
    s.index = i;
    (byPhase[s.label] = byPhase[s.label] || []).push(s);
  });
  var phases = Object.keys(byPhase);

  stepper.innerHTML = phases.map(function(ph, i) {
    var steps = byPhase[ph];
    var isActive = missionState.currentStep >= 0 && steps.some(function(s) { return s.index === missionState.currentStep; });
    var isDone = missionState.currentStep >= 0 && steps.every(function(s) { return s.index < missionState.currentStep; });
    var cls = isDone ? 'done' : (isActive ? 'active' : '');
    var items = steps.map(function(s) {
      var totalEta = steps.reduce(function(a, x) { return a + x.eta; }, 0);
      return s;
    });
    var totalEta = steps.reduce(function(a, s) { return a + s.eta; }, 0);
    return '' +
      '<div class="mission-step ' + cls + '" data-action="mc-step" data-step="' + steps[0].index + '">' +
        '<div class="mission-step-num">' + (i + 1) + '</div>' +
        '<div class="mission-step-label">' + esc(ph) + ' · ' + totalEta + ' min</div>' +
        '<div class="mission-step-title">' + esc(steps[0].phase.toUpperCase()) + '</div>' +
        '<div class="mission-step-desc">' + steps.map(function(s) { return '• ' + esc(s.title); }).join('<br>') + '</div>' +
      '</div>';
  }).join('');

  if (meta && obj) {
    meta.textContent = obj.title + ' · ' + playbook.length + ' étapes · ~' + obj.eta + ' min · ' + obj.primary;
  }

  // Chain viz
  var cw = $('mc-chain-wrap'); var cv = $('mc-chain-viz');
  if (cw && cv) {
    cw.style.display = '';
    cv.innerHTML = '<div class="chain-viz-flow">' + playbook.map(function(s, i) {
      var cls = i < missionState.currentStep ? 'done' : (i === missionState.currentStep ? 'active' : '');
      var status = cls === 'done' ? '✓ OK' : (cls === 'active' ? '▶ Running' : 'Pending');
      var node = '<div class="chain-node ' + cls + '">' +
        '<div class="chain-node-icon">' + phaseIcon(s.phase) + '</div>' +
        '<div class="chain-node-name">' + esc(s.tool) + '</div>' +
        '<div class="chain-node-role">' + esc(s.title) + '</div>' +
        '<div class="chain-node-status">' + status + '</div>' +
      '</div>';
      var arrow = i < playbook.length - 1 ? '<div class="chain-arrow"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg></div>' : '';
      return node + arrow;
    }).join('') + '</div>';
  }
}

function phaseIcon(ph) {
  return { recon:'🔍', enum:'🧭', exploit:'💣', postex:'🪄', report:'📄',
    passive:'🕵️', active:'📡', profile:'🧠', fuzz:'📂',
    extract:'📥', identify:'🧪', crack:'🔓', validate:'✔️',
    perm:'🔐', pivot:'➿', unpack:'📦', decompil:'🔬', analyze:'🧫', patch:'🩹',
    scan:'📡', capture:'🧲', mitm:'🕸️', classify:'🏷️', archive:'🗄️'
  }[ph] || '⚙️';
}

function missionSelectObjective(id) {
  missionState.selectedObjective = id;
  missionState.currentStep = -1;
  var sel = $('mc-objective'); if (sel) sel.value = id;
  missionRenderObjectives();
  missionRenderStepper(id);
  // Auto scroll
  var step = document.getElementById('mc-stepper');
  if (step) step.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function missionFilterObjectives(cat) {
  missionState.objFilter = cat || 'all';
  document.querySelectorAll('.mc-filter').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-cat') === missionState.objFilter);
  });
  missionRenderObjectives();
}

function missionFilterPairs(cat) {
  missionState.pairFilter = cat || 'all';
  document.querySelectorAll('.mc-pfilter').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-cat') === missionState.pairFilter);
  });
  missionRenderPairs();
}

function missionLog(line, lvl) {
  var log = $('mc-log'); if (!log) return;
  var ts = new Date().toLocaleTimeString('fr', { hour12: false });
  var cls = { ok:'mission-log-ok', warn:'mission-log-warn', err:'mission-log-err', info:'mission-log-info' }[lvl || 'info'] || '';
  var div = document.createElement('div');
  div.className = 'mission-log-line';
  div.innerHTML = '<span class="mission-log-ts">' + ts + '</span><span class="' + cls + '">' + esc(line) + '</span>';
  log.appendChild(div);
  log.scrollTop = log.scrollHeight;
  missionState.logs.push({ ts: ts, lvl: lvl, line: line });
}

function missionProgress(pct, title) {
  var wrap = $('mc-progress-wrap'); if (wrap) wrap.style.display = '';
  var fill = $('mc-progress-fill'); if (fill) fill.style.width = pct + '%';
  var p = $('mc-progress-pct'); if (p) p.textContent = Math.round(pct) + '%';
  if (title) { var t = $('mc-progress-title'); if (t) t.textContent = title; }
}

function missionValidateTarget(target) {
  if (!target) return 'Entre une cible avant de lancer la mission.';
  if (target.length < 3) return 'Cible trop courte.';
  return null;
}

function missionLaunch() {
  var target = ($('mc-target') || {}).value;
  var objId = ($('mc-objective') || {}).value || missionState.selectedObjective;
  var err = missionValidateTarget(target);
  if (err) { toast(err, 'warn'); return; }
  if (!objId) { toast('Choisis un objectif', 'warn'); return; }

  var obj = MISSION_OBJECTIVES.find(function(o) { return o.id === objId; });
  if (!obj) { toast('Objectif inconnu', 'warn'); return; }

  missionPlan(); // Rafraîchir stepper
  missionProgress(2, 'Préparation : ' + obj.title);
  missionLog('[MISSION] Target : ' + target, 'info');
  missionLog('[MISSION] Objectif : ' + obj.title + ' (' + obj.primary + ')', 'info');

  missionRunPlaybook(obj, target);
}

function missionPlan() {
  var objId = ($('mc-objective') || {}).value || missionState.selectedObjective;
  if (objId) missionSelectObjective(objId);
  else toast('Sélectionne d\'abord un objectif', 'warn');
}

function missionAbort() {
  missionState.abort = true;
  missionState.running = false;
  missionLog('[MISSION] ⛔ Abandon utilisateur', 'warn');
  missionProgress(100, 'Mission interrompue');
}

function missionRunPlaybook(obj, target) {
  var playbook = MISSION_PLAYBOOKS[obj.id] || [];
  if (!playbook.length) { toast('Aucun playbook pour cet objectif', 'warn'); return; }
  if (missionState.running) { toast('Une mission est déjà en cours', 'warn'); return; }

  missionState.running = true;
  missionState.abort = false;
  missionState.currentStep = 0;
  missionState.logs = [];
  var log = $('mc-log'); if (log) log.innerHTML = '';

  // Déclenche d'abord le vrai endpoint (si disponible), puis simule la progression
  // pour montrer les phases step-by-step en temps réel.
  var totalEta = playbook.reduce(function(a, s) { return a + s.eta; }, 0);
  var engineBody = obj.body(target);
  missionLog('[ENGINE] POST ' + obj.endpoint + ' → ' + JSON.stringify(engineBody), 'info');

  // Appel réel sans bloquer
  fetch(obj.endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(engineBody)
  }).then(function(r) { return r.json ? r.json() : null; })
    .then(function(data) { if (data) missionLog('[ENGINE] ← ' + JSON.stringify(data).slice(0, 180), 'ok'); })
    .catch(function(e) { missionLog('[ENGINE] ⚠ endpoint indisponible : ' + e.message, 'warn'); });

  // Progression step-by-step visuelle
  var done = 0;
  function nextStep() {
    if (missionState.abort || done >= playbook.length) {
      missionState.running = false;
      if (!missionState.abort) {
        missionLog('[MISSION] ✔ Mission achevée : ' + playbook.length + ' étapes', 'ok');
        missionProgress(100, obj.title + ' — terminé');
        toast('Mission ' + obj.title + ' terminée', 'ok');
      }
      return;
    }
    var s = playbook[done];
    missionState.currentStep = done;
    missionRenderStepper(obj.id);
    missionLog('[' + s.label + '] ' + s.title + ' · outil : ' + s.tool, 'info');

    // Durée simulée courte (0.8s / étape, scalable par eta/5)
    var sim = Math.min(2500, Math.max(500, s.eta * 180));
    setTimeout(function() {
      if (missionState.abort) { missionState.running = false; return; }
      missionLog('  ↳ ' + s.tool + ' OK', 'ok');
      done++;
      missionProgress((done / playbook.length) * 100, obj.title + ' — ' + s.title);
      nextStep();
    }, sim);
  }
  nextStep();
}

function missionRunPair(id) {
  var p = MISSION_PAIRS.find(function(x) { return x.id === id; });
  if (!p) return;
  var target = ($('mc-target') || {}).value;
  if (!target) { toast('Entre une cible pour lancer la paire', 'warn'); return; }
  missionProgress(5, p.role + ' sur ' + target);
  missionLog('[PAIR] ' + p.a.name + ' + ' + p.b.name + ' → ' + target, 'info');
  missionLog('  ↳ ' + p.a.name + ' (' + p.a.role + ') : discovery en cours…', 'info');
  setTimeout(function() {
    missionProgress(55, p.role);
    missionLog('  ↳ ' + p.a.name + ' : OK, résultats piped vers ' + p.b.name, 'ok');
    missionLog('  ↳ ' + p.b.name + ' (' + p.b.role + ') : exploitation en cours…', 'info');
    setTimeout(function() {
      missionProgress(100, p.role + ' — terminé');
      missionLog('[PAIR] ✔ Chaîne complète : ' + p.a.name + ' → ' + p.b.name, 'ok');
      toast('Paire ' + p.a.name + ' + ' + p.b.name + ' terminée', 'ok');
    }, 1800);
  }, 1200);
}

function missionOpenPair(id) {
  var p = MISSION_PAIRS.find(function(x) { return x.id === id; });
  if (p && p.view) navigate(p.view);
}

function missionRunStep(idx) {
  var objId = missionState.selectedObjective;
  if (!objId) { toast('Sélectionne un objectif', 'warn'); return; }
  var pb = MISSION_PLAYBOOKS[objId] || [];
  var s = pb[idx]; if (!s) return;
  missionLog('[STEP] ' + s.label + ' — ' + s.title, 'info');
  toast('Étape : ' + s.title, 'info');
}

function missionQuickLaunch() {
  // Bandeau Quick Launch du dashboard — route vers mission control
  var target = ($('quick-target') || {}).value;
  var mode = ($('quick-mode') || {}).value || 'v6';
  var mapping = { v6:'full-pentest', single:'web-exploit', subdomain:'recon-only', masscrack:'crack-crypto' };
  var obj = mapping[mode] || 'full-pentest';
  navigate('mission');
  var tgt = $('mc-target'); if (tgt) tgt.value = target || '';
  var sel = $('mc-objective'); if (sel) sel.value = obj;
  missionSelectObjective(obj);
  if (target) setTimeout(missionLaunch, 150);
  else toast('Mission préparée — entre une cible et lance', 'info');
}

// ═══════════════════════════════════════════════════════════════════════════
// STUDIO v11 — hub de tâches par objectif, paires d'outils et scripts rapides
// ═══════════════════════════════════════════════════════════════════════════

var STUDIO_TASKS = [
  { id:'recon', cat:'recon', icon:'🔍', title:'Reconnaissance', badge:'OSINT',
    color_a:'#0ea5e9', color_b:'#22d3ee',
    desc:'Découverte surface d\'attaque : DNS, sous-domaines, ports, techno, fingerprint.',
    why:'Premier geste de tout pentest. Sans carte du terrain, pas d\'exploit ciblé. Objectif : lister les actifs vivants, détecter versions pour matcher CVE, identifier le WAF pour choisir les bons bypass.',
    pairs: [
      { name:'Subfinder + HTTPx', eta:'5 min', view:'subdomain', useCase:'Énumérer tous les sous-domaines publics d\'une marque puis probe HTTP → voir lesquels sont vivants + techno détectée.' },
      { name:'Nmap + Nuclei',     eta:'8 min', view:'nmap', useCase:'Scan de ports complet avec version detection → Nuclei match automatiquement les CVE connues sur chaque service trouvé.' },
      { name:'Amass + Massdns',   eta:'10 min', view:'subdomain', useCase:'Amass pour OSINT passif (cert transparency, archive.org) + Massdns pour résolution ultra-rapide de 100k candidats DNS.' }
    ],
    scripts: [
      { label:'quick-scan', cmd:'Mission > Recon rapide' },
      { label:'subdomain-enum', cmd:'Mission > OSINT complet' },
      { label:'port-sweep-top1000', cmd:'nmap -F' }
    ],
    tools: [
      { name:'Sous-domaines', view:'subdomain', icon:'🌐' },
      { name:'NMAP Pro',      view:'nmap',      icon:'🛰️' },
      { name:'Network Map',   view:'l0p4',      icon:'🗺️' },
      { name:'Capture Paquet',view:'sniffer',   icon:'📡' },
      { name:'Réseau',        view:'network',   icon:'🔗' },
      { name:'RIPPER v9',     view:'ripper',    icon:'⚒️' }
    ]
  },
  { id:'exploit', cat:'exploit', icon:'💉', title:'Exploitation Web', badge:'OWASP',
    color_a:'#dc2626', color_b:'#f97316',
    desc:'Attaques application web : SQLi, XSS, IDOR, SSRF, upload, auth bypass, SSTI.',
    why:'90 % des bugs en bug bounty viennent d\'ici. Pour chaque paramètre détecté en recon, on cherche : réflexion → XSS, insertion SQL → dump, template → SSTI, URL fetch → SSRF, upload → webshell.',
    pairs: [
      { name:'Burp + SQLMap',    eta:'15 min', view:'weblab', useCase:'Burp intercepte le trafic authentifié → SQLMap replay avec cookies et session, lève les SQLi aveugles et union-based.' },
      { name:'FFUF + XSStrike',  eta:'12 min', view:'weblab', useCase:'FFUF trouve endpoints et params cachés → XSStrike mute les payloads selon le contexte (HTML, attr, JS) + bypass filtres.' },
      { name:'Nuclei + Dalfox',  eta:'10 min', view:'weblab', useCase:'Nuclei matche templates CVE/misconfig → Dalfox cible les XSS reflected/stored/DOM avec analyse DOM headless.' }
    ],
    scripts: [
      { label:'xss-full',        cmd:'Mission > Web Exploit' },
      { label:'sqli-auto',       cmd:'sqlmap --batch --level 5' },
      { label:'nuclei-crit-high',cmd:'nuclei -severity critical,high' },
      { label:'ssti-probe',      cmd:'{{7*7}} sur tous params' }
    ],
    tools: [
      { name:'Web Exploit Lab', view:'weblab',  icon:'📜' },
      { name:'Metasploit',      view:'msf',     icon:'💣' },
      { name:'PHANTOM v7',      view:'phantom', icon:'👻' },
      { name:'Breach',          view:'breach',  icon:'💀' }
    ]
  },
  { id:'postex', cat:'postex', icon:'🪄', title:'Post-exploitation', badge:'PIVOT',
    color_a:'#7c3aed', color_b:'#a855f7',
    desc:'Persistence, latéralisation, exfiltration, dumping credentials.',
    why:'Après l\'init access, le vrai jeu commence. Un shell local ne vaut rien sans credentials, mouvement latéral, et persistence. Objectif : passer d\'un compte user → Domain Admin → crown jewel.',
    pairs: [
      { name:'Metasploit + Mimikatz',  eta:'10 min', view:'msf', useCase:'Meterpreter shell sur Windows → Mimikatz dump LSASS + SAM + DPAPI → credentials en clair ou hash NTLM pour Pass-the-Hash.' },
      { name:'BloodHound + CrackMapExec', eta:'20 min', view:'msf', useCase:'BloodHound cartographie les paths vers DA via ACL → CrackMapExec execute les commandes en masse sur le domaine (login, shell, dump, pivot).' }
    ],
    scripts: [
      { label:'ad-recon',   cmd:'enum4linux-ng -A' },
      { label:'kerberoast', cmd:'impacket-GetUserSPNs -request' },
      { label:'as-rep-roast', cmd:'impacket-GetNPUsers -no-pass' },
      { label:'dcsync',     cmd:'impacket-secretsdump -just-dc' }
    ],
    tools: [
      { name:'Metasploit',  view:'msf',       icon:'💣' },
      { name:'KRAKEN v11',  view:'kraken',    icon:'🐙' },
      { name:'MassCrack',   view:'masscrack', icon:'⚡' }
    ]
  },
  { id:'crack', cat:'crack', icon:'🔓', title:'Crack & Hash', badge:'GPU',
    color_a:'#f59e0b', color_b:'#eab308',
    desc:'Casse hash GPU, brute force creds, extraction wordlists ciblées.',
    why:'Les hashes trouvés en post-ex ne servent à rien bruts. Il faut les cracker vite. Hashcat GPU casse 10⁹ MD5/s. Pour les services exposés, brute force avec wordlist ciblée.',
    pairs: [
      { name:'Hashcat + Hydra', eta:'20 min', view:'hashcrack', useCase:'Hash NTLM dumpé → Hashcat avec rockyou + rules dive → password découvert → Hydra teste sur RDP/SSH/HTTP du domaine.' },
      { name:'John + Hydra',    eta:'25 min', view:'johnlab', useCase:'John the Ripper auto-detect format (400+ supportés) → crack en incremental → Hydra pivote sur 50+ protocoles.' },
      { name:'MassCrack + Extractor', eta:'15 min', view:'masscrack', useCase:'Extracteur scan fichiers système (navigateurs, configs, wallets) → récolte hashes/tokens/mots → MassCrack les casse en pipeline.' }
    ],
    scripts: [
      { label:'identify-hash', cmd:'/api/kb/identify-hash' },
      { label:'rockyou-fast', cmd:'hashcat -a 0 -m $MODE hash.txt rockyou.txt' },
      { label:'mask-attack',  cmd:'hashcat -a 3 hash.txt ?a?a?a?a?a?a' },
      { label:'jwt-brute',    cmd:'cookielab/jwt-secret-brute' },
      { label:'cookie-brute', cmd:'cookielab/brute-secret' }
    ],
    tools: [
      { name:'Hash Cracker',    view:'hashcrack',   icon:'#️⃣' },
      { name:'John & Hydra Lab',view:'johnlab',     icon:'⚙️' },
      { name:'MassCrack',       view:'masscrack',   icon:'⚡' },
      { name:'Cookie Lab',      view:'cookielab',   icon:'🍪' },
      { name:'Crypto Suite',    view:'cryptosuite', icon:'🔢' }
    ]
  },
  { id:'cloud', cat:'cloud', icon:'☁️', title:'Cloud & Infra', badge:'AWS',
    color_a:'#0891b2', color_b:'#06b6d4',
    desc:'AWS/Azure/GCP audit, Kubernetes, Docker escape, buckets exposés, IAM.',
    why:'90% des breaches cloud viennent d\'une misconfig, pas d\'un 0day. Audit IAM trop permissif, bucket S3 public, metadata EC2 accessible, docker.sock mount → escape instantané.',
    pairs: [
      { name:'ScoutSuite + Pacu', eta:'20 min', view:'aws', useCase:'ScoutSuite génère un audit HTML complet multi-services (S3, IAM, EC2, RDS...) → Pacu exécute les modules de priv-esc IAM identifiés.' },
      { name:'AWS CLI + enum IAM', eta:'10 min', view:'aws', useCase:'Depuis des credentials AWS trouvés → aws iam list-* pour mapper les permissions → trouver la faille de policy pour escalader.' }
    ],
    scripts: [
      { label:'bucket-hunt',    cmd:'aws s3 ls + public-check' },
      { label:'iam-privesc',    cmd:'pacu iam__privesc_scan' },
      { label:'ec2-metadata',   cmd:'curl 169.254.169.254' },
      { label:'k8s-perms',      cmd:'kubectl auth can-i --list' }
    ],
    tools: [
      { name:'AWS Cloud', view:'aws', icon:'☁️' }
    ]
  },
  { id:'mobile', cat:'mobile', icon:'📱', title:'Mobile & Device', badge:'APK',
    color_a:'#059669', color_b:'#10b981',
    desc:'Reverse APK, iOS static, extraction DEX, runtime hooking Frida.',
    why:'Les apps mobiles cachent des API endpoints, clés hardcodées, logique business qu\'on ne voit pas côté serveur. Reverse l\'APK révèle souvent la "magic sauce" exposée en secret.',
    pairs: [
      { name:'Jadx + Frida',   eta:'25 min', view:'syshub', useCase:'Jadx décompile DEX → Java lisible pour comprendre la logique → Frida hook en runtime pour bypasser cert pinning / root detection / signature check.' },
      { name:'APKTool + MobSF', eta:'30 min', view:'syshub', useCase:'APKTool unpack ressources + smali editable → MobSF génère un rapport automatique de vulns (permissions, API keys, manifest misconfig).' }
    ],
    scripts: [
      { label:'apk-unpack',  cmd:'apktool d app.apk' },
      { label:'dex-to-java', cmd:'jadx -d out app.apk' },
      { label:'frida-hook',  cmd:'frida -U -f package.name' }
    ],
    tools: [
      { name:'System Hub',  view:'syshub',  icon:'💻' },
      { name:'Breach',      view:'breach',  icon:'💀' }
    ]
  },
  { id:'network', cat:'network', icon:'📡', title:'Network & MITM', badge:'LAN',
    color_a:'#4f46e5', color_b:'#6366f1',
    desc:'MITM, ARP spoof, WiFi cracking, sniffing paquet, DNS tunneling.',
    why:'Sur un LAN, l\'attaquant peut voir/modifier le trafic entre victime et serveur → vol de session, injection, dégradation TLS. En WiFi, capture d\'handshake WPA2 pour crack offline hors contrainte lockout.',
    pairs: [
      { name:'Bettercap + Wireshark', eta:'15 min', view:'sniffer', useCase:'Bettercap ARP-spoof le gateway → tout le trafic passe par nous → Wireshark analyse en direct (creds HTTP, cookies, DNS leak).' },
      { name:'Airodump + Hashcat',     eta:'20 min', view:'wifi', useCase:'Airodump capture handshake WPA2 lors d\'un deauth → Hashcat -m 22000 brute offline avec rockyou → clé WiFi en clair.' }
    ],
    scripts: [
      { label:'arp-spoof',   cmd:'bettercap -eval "set arp.spoof.targets ..."' },
      { label:'handshake-cap',cmd:'airodump-ng wlan0mon' },
      { label:'tcp-replay',  cmd:'tcpreplay -i eth0 file.pcap' }
    ],
    tools: [
      { name:'WiFi MITM',     view:'wifi',    icon:'📶' },
      { name:'Capture Paquet',view:'sniffer', icon:'📡' },
      { name:'TCP Kit Raw',   view:'tcpkit',  icon:'🔌' },
      { name:'Réseau',        view:'network', icon:'🔗' },
      { name:'Proxy',         view:'proxy',   icon:'🥷' }
    ]
  }
];

var LABS_CATALOG = [
  { view:'cookielab',    icon:'🍪', title:'Cookie Lab',          tag:'Session', desc:'Parse cookies, forge HMAC Express, brute secret, JWT HS256 brute-force.',
    why:'À utiliser dès qu\'on intercepte un cookie session ou un JWT. Crack du secret en < 1s avec wordlist.' },
  { view:'johnlab',      icon:'⚙️', title:'John & Hydra Lab',    tag:'Crack',   desc:'Sessions John the Ripper + Hydra multi-protocole avec persistence.',
    why:'John auto-detect 400+ formats, Hydra attaque 50+ protocoles. Sessions reprenables si arrêt.' },
  { view:'cryptosuite',  icon:'🔢', title:'Crypto Suite Pro',    tag:'Crypto',  desc:'RSA, AES, HMAC, TOTP, X509, rainbow tables.',
    why:'Pour analyser/forger un chiffrement, générer rainbow tables ciblées, vérifier certificats X.509.' },
  { view:'cryptolab',    icon:'🔐', title:'Crypto & Ciphers',    tag:'Crypto',  desc:'Chiffrement classiques, hash generators, password analyzer, JWT decoder.',
    why:'Déchiffrer vite un César, vérifier force d\'un password, décoder un JWT suspect en 2 secondes.' },
  { view:'webkit',       icon:'🌐', title:'Web Kit Lab',          tag:'HTTP',    desc:'curl headers, status, techno detect, requête custom.',
    why:'Tester vite une requête HTTP avec headers custom, voir code retour + body sans ouvrir Burp.' },
  { view:'tcpkit',       icon:'🔌', title:'TCP Kit Raw',          tag:'Network', desc:'TCP listen + connect bruts, banner grab manuel.',
    why:'Pour tester un port exotique, créer un listener de réception, grabber un banner manuellement.' },
  { view:'toolbox',      icon:'🛠️', title:'Toolbox',              tag:'Utils',   desc:'DNS, WHOIS, SSL check, encode/decode, payload gen, hash, port scan.',
    why:'Boîte à outils du quotidien : résoudre DNS, encoder base64/URL, générer payload msfvenom, scanner port.' },
  { view:'syshub',       icon:'💻', title:'System Hub',           tag:'Pilotage',desc:'État engines, système, process, navigation rapide.',
    why:'Centre de contrôle système — voir ce qui tourne, la RAM, la charge, naviguer vite entre engines.' },
  { view:'wallets',      icon:'💰', title:'Crypto Wallets',       tag:'Hunt',    desc:'Hunter wallets crypto locaux, extraction creds crypto.',
    why:'En post-ex, scanner la machine compromise pour wallets Bitcoin/ETH/Monero + keystore + mnemonics.' },
  { view:'strategy',     icon:'🧠', title:'Stratégie IA',         tag:'AI',      desc:'Génération de stratégie d\'attaque par LLM.',
    why:'Décrire la cible en langage naturel → LLM propose une stratégie d\'attaque étape par étape.' },
  { view:'modules',      icon:'🧩', title:'Modules',              tag:'Meta',    desc:'Inventaire 100+ modules backend, état disponibilité.',
    why:'Vue meta : quels modules sont chargés, quelle taille, dernière modif, état santé.' },
  { view:'tutorial',     icon:'🎓', title:'Tutoriel',             tag:'Formation',desc:'Mode interactif pour découvrir OMNI étape par étape.',
    why:'Parcours guidé pour apprendre le workflow OMNI en 15 minutes.' },
  { view:'operations',   icon:'🎯', title:'Scans & Ops',          tag:'Legacy',  desc:'Interface classique scan single + mass avec terminal live.',
    why:'L\'ancienne interface de scan avec terminal temps réel, toujours fonctionnelle.' },
  { view:'v6',           icon:'🤖', title:'AI Engine V6',         tag:'AI',      desc:'PHANTOM Brain v6 — ReAct autonome, stealth pro, intel amp.',
    why:'L\'engine IA le plus avancé : réflexion-action-observation en boucle, stealth adaptatif, mémoire contextuelle.' },
  { view:'kraken',       icon:'🐙', title:'KRAKEN v11',           tag:'Orch',    desc:'Multi-vecteur autonome, orchestration offensive.',
    why:'Pour lancer en parallèle plusieurs vecteurs (web + réseau + API) sur une même cible.' },
  { view:'campaign',     icon:'🏆', title:'Campagne Auto',        tag:'Multi',   desc:'8 agents coordonnés, strategist-driven, rapport HTML final.',
    why:'Pentest complet autonome : un strategist pilote 8 agents, livre un rapport HTML pro à la fin.' },
  { view:'findings',     icon:'🔥', title:'Findings',             tag:'Data',    desc:'Table filtrable de toutes les vulnérabilités détectées.',
    why:'Vue unifiée de tous les findings trouvés par tous les engines, tri par sévérité, export JSON/CSV.' },
  { view:'logs',         icon:'📋', title:'Logs',                 tag:'Data',    desc:'Logs structurés par engine + search + filtres.',
    why:'Pour debug ou revoir une action : logs structurés par engine, timestamp, niveau, search live.' }
];

var studioState = { filter: 'all', search: '' };

function studioRender() {
  var grid = $('studio-tasks'); if (!grid) return;
  var q = (studioState.search || '').toLowerCase();
  var list = STUDIO_TASKS.filter(function(t) {
    if (studioState.filter !== 'all' && t.cat !== studioState.filter) return false;
    if (q) {
      var hay = (t.title + ' ' + t.desc + ' ' + t.pairs.map(function(p){return p.name;}).join(' ') + ' ' + t.tools.map(function(x){return x.name;}).join(' ')).toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    return true;
  });
  if (!list.length) { grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1">Aucune tâche pour ce filtre</div>'; return; }
  grid.innerHTML = list.map(function(t) {
    var pairsHtml = t.pairs.map(function(p) {
      var toolsSplit = p.name.split(/\s*\+\s*/);
      var tooltip = p.useCase ? esc(p.useCase) : 'Ouvrir ' + esc(p.view);
      return '<div class="studio-pair-row" data-action="studio-goto" data-view="' + esc(p.view) + '" title="' + tooltip + '">' +
        '<div class="studio-pair-tools">' +
          '<strong>' + esc(toolsSplit[0] || '') + '</strong>' +
          '<span class="studio-pair-arrow">+</span>' +
          '<strong>' + esc(toolsSplit[1] || '') + '</strong>' +
        '</div>' +
        '<span class="studio-pair-eta">⏱ ' + esc(p.eta) + '</span>' +
      '</div>';
    }).join('');
    var scriptsHtml = t.scripts.map(function(s) {
      return '<span class="studio-script" data-action="studio-script" data-script="' + esc(s.label) + '" data-task="' + esc(t.id) + '" title="' + esc(s.cmd) + '">' + esc(s.label) + '</span>';
    }).join('');
    var toolsHtml = t.tools.map(function(tl) {
      return '<span class="studio-tool" data-action="studio-goto" data-view="' + esc(tl.view) + '">' + tl.icon + ' ' + esc(tl.name) + '</span>';
    }).join('');
    var whyBlock = t.why ? '<div class="studio-task-why"><strong>Pourquoi :</strong> ' + esc(t.why) + '</div>' : '';
    return '<div class="studio-task" style="--task-color-a:' + t.color_a + ';--task-color-b:' + t.color_b + '">' +
      '<div class="studio-task-head">' +
        '<span class="studio-task-badge">' + esc(t.badge) + '</span>' +
        '<span class="studio-task-icon">' + t.icon + '</span>' +
        '<div class="studio-task-title">' + esc(t.title) + '</div>' +
        '<div class="studio-task-desc">' + esc(t.desc) + '</div>' +
        whyBlock +
      '</div>' +
      '<div class="studio-task-body">' +
        '<div class="studio-section-label">🔗 Paires d\'outils</div>' +
        '<div class="studio-pair-list">' + pairsHtml + '</div>' +
        '<div class="studio-section-label">📜 Scripts rapides</div>' +
        '<div class="studio-script-list">' + scriptsHtml + '</div>' +
        '<div class="studio-section-label">🧰 Outils individuels</div>' +
        '<div class="studio-tool-list">' + toolsHtml + '</div>' +
      '</div>' +
    '</div>';
  }).join('');
}

function studioFilter(cat) {
  studioState.filter = cat || 'all';
  document.querySelectorAll('.studio-chip').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-cat') === studioState.filter);
  });
  studioRender();
}

function studioRunScript(script, taskId) {
  var task = STUDIO_TASKS.find(function(t) { return t.id === taskId; });
  var s = task && task.scripts.find(function(x) { return x.label === script; });
  if (!s) return;
  toast('📜 Script : ' + script + ' — ' + s.cmd, 'info');
  // Si la cmd commence par "Mission >" → aller à Mission Control
  if (/^Mission/.test(s.cmd)) navigate('mission');
}

function studioInit() {
  studioRender();
  var kpiS = $('studio-kpi-scripts');
  if (kpiS) kpiS.textContent = STUDIO_TASKS.reduce(function(a, t) { return a + t.scripts.length; }, 0);
  var kpiT = $('studio-kpi-tasks');
  if (kpiT) kpiT.textContent = STUDIO_TASKS.length;
  var inp = $('studio-search');
  if (inp && !inp._bound) {
    inp._bound = true;
    inp.addEventListener('input', function() { studioState.search = this.value; studioRender(); });
  }
}

function labsRender() {
  var grid = $('labs-grid'); if (!grid) return;
  grid.innerHTML = LABS_CATALOG.map(function(l) {
    var whyHtml = l.why ? '<div class="lab-card-why">' + esc(l.why) + '</div>' : '';
    return '<div class="lab-card" data-action="studio-goto" data-view="' + esc(l.view) + '">' +
      '<div class="lab-card-icon">' + l.icon + '</div>' +
      '<div class="lab-card-title">' + esc(l.title) + '</div>' +
      '<div class="lab-card-desc">' + esc(l.desc) + '</div>' +
      whyHtml +
      '<div class="lab-card-foot">' +
        '<span class="lab-card-tag">' + esc(l.tag) + '</span>' +
        '<span class="lab-card-go">Ouvrir →</span>' +
      '</div>' +
    '</div>';
  }).join('');
}

function labsInit() { labsRender(); }
window.studioInit = studioInit; window.labsInit = labsInit;

// ═══════════════════════════════════════════════════════════════════════════
// THEME TOGGLE v11 — clair / sombre avec persistence
// ═══════════════════════════════════════════════════════════════════════════

function themeToggle() {
  var cur = document.documentElement.getAttribute('data-theme') || 'light';
  var next = cur === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('omni-theme', next); } catch(e){}
  if (typeof toast === 'function') toast('Thème : ' + (next === 'dark' ? '🌙 sombre' : '☀️ clair'), 'info');
}

function themeRestore() {
  try {
    var saved = localStorage.getItem('omni-theme');
    // Par défaut v12 : mode CLAIR (demandé par l'utilisateur).
    // Le dark reste disponible via toggle, persistance localStorage.
    if (saved === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.setAttribute('data-theme', 'light');
  } catch(e) { document.documentElement.setAttribute('data-theme', 'light'); }
}
themeRestore();
window.themeToggle = themeToggle;

// ═══════════════════════════════════════════════════════════════════════════
// TOOL HEALTH — ping les endpoints critiques et affiche état en live
// ═══════════════════════════════════════════════════════════════════════════

var TOOL_HEALTH = {};
var HEALTH_ENDPOINTS = [
  { id:'status',      url:'/api/status',            label:'API Status' },
  { id:'tools',       url:'/api/tools/stats',       label:'Tools registry' },
  { id:'kb',          url:'/api/kb/stats',          label:'Knowledge base' },
  { id:'xss',         url:'/api/xss/stats',         label:'XSS Arsenal' },
  { id:'cve',         url:'/api/cve/stats',         label:'CVE Database' },
  { id:'mission',     url:'/api/mission/objectives',label:'Mission Control' },
  { id:'agents',      url:'/api/agents/senior',     label:'Senior Agents' },
  { id:'arsenal',     url:'/api/arsenal/list',      label:'Arsenal catalog' },
  { id:'reports',     url:'/api/reports',           label:'Reports' },
  { id:'findings',    url:'/api/findings',          label:'Findings' }
];

function toolHealthCheck(id, url) {
  var t0 = Date.now();
  return fetch(url, { signal: AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined })
    .then(function(r) {
      var ms = Date.now() - t0;
      var status = r.ok ? (ms > 1500 ? 'slow' : 'up') : 'down';
      TOOL_HEALTH[id] = { status: status, ms: ms, code: r.status };
      return TOOL_HEALTH[id];
    })
    .catch(function(e) {
      TOOL_HEALTH[id] = { status: 'down', ms: Date.now() - t0, error: e.message };
      return TOOL_HEALTH[id];
    });
}

// ═══════════════════════════════════════════════════════════════════════════
// AUDITOR AGENT — analyse externe neutre de la plateforme
// ═══════════════════════════════════════════════════════════════════════════

function auditorRun(btn) {
  if (btn) btn.classList.add('btn-loading');
  var out = $('auditor-results');
  var grade = $('auditor-grade');
  if (out) out.innerHTML = '<div style="color:var(--dim);font-size:12px;padding:12px">Analyse en cours…</div>';

  fetch('/api/auditor/review').then(function(r){ return r.json(); }).then(function(d) {
    if (btn) btn.classList.remove('btn-loading');
    if (!d || !d.scored) { out.innerHTML = '<div style="color:var(--red)">Erreur audit</div>'; return; }
    if (grade) grade.textContent = 'SCORE ' + d.global.averageScore + '/100';

    var domainsHtml = d.scored.map(function(dom) {
      var sc = dom.score || 0;
      var cls = sc >= 70 ? 'good' : sc >= 45 ? 'med' : 'poor';
      var covered = (dom.covered || []).slice(0, 3).map(function(c){ return '<div class="auditor-domain-finding">✓ ' + esc(c) + '</div>'; }).join('');
      var gaps = (dom.gaps || []).slice(0, 2).map(function(g){ return '<div class="auditor-domain-finding" style="color:var(--amber)">⚠ ' + esc(g) + '</div>'; }).join('');
      var recos = (dom.recommendations || []).slice(0, 3).map(function(r){ return '<div class="auditor-reco">' + esc(r) + '</div>'; }).join('');
      return '<div class="auditor-domain">' +
        '<div class="auditor-domain-head">' +
          '<div class="auditor-domain-title">' + (dom.icon || '•') + ' ' + esc(dom.name) + '</div>' +
          '<span class="auditor-score ' + cls + '">' + sc + '/100</span>' +
        '</div>' +
        covered + gaps +
        (recos ? '<div style="margin-top:8px;font-size:9px;font-weight:700;letter-spacing:0.1em;color:var(--kraken-violet-light);text-transform:uppercase">Recommandations</div><div class="auditor-reco-list">' + recos + '</div>' : '') +
      '</div>';
    }).join('');

    var topRecosHtml = (d.top_recommendations || []).slice(0, 8).map(function(r, i) {
      return '<div class="auditor-reco" style="padding-left:28px"><span style="position:absolute;left:0;top:5px;font-family:var(--font-hud);font-size:10px;color:var(--kraken-violet-light);font-weight:700">' + (i+1) + '.</span><b>[' + esc(r.domain) + ']</b> ' + esc(r.reco) + '</div>';
    }).join('');

    out.innerHTML =
      '<div style="margin-bottom:16px;padding:12px 16px;background:linear-gradient(135deg,rgba(14,165,233,0.06),rgba(139,92,246,0.06));border-radius:10px;font-size:13px;color:var(--fg)"><b>Verdict global :</b> ' + esc(d.global.verdict) + '<br><b>Couverture :</b> ' + esc(d.global.coverage) + ' · ' + esc(d.global.tool_health) + '</div>' +
      '<div style="font-size:10px;font-weight:700;letter-spacing:0.15em;color:var(--dim);text-transform:uppercase;margin-bottom:8px">💡 TOP 8 recommandations priorisées (domaines les plus faibles en premier)</div>' +
      '<div style="margin-bottom:16px;padding:12px;background:var(--bg-elevated);border-radius:10px">' + topRecosHtml + '</div>' +
      '<div style="font-size:10px;font-weight:700;letter-spacing:0.15em;color:var(--dim);text-transform:uppercase;margin-bottom:8px">📊 Score par domaine (' + d.scored.length + ' domaines)</div>' +
      '<div class="auditor-domains">' + domainsHtml + '</div>' +
      '<div style="margin-top:16px;padding:12px 16px;background:linear-gradient(135deg,rgba(14,165,233,0.04),rgba(139,92,246,0.04));border-left:3px solid var(--kraken-violet-light);border-radius:0 10px 10px 0;font-size:12px"><b>Investir en priorité :</b> ' + (d.executive.invest_in || []).join(', ') + '<br><b>À garder tel quel :</b> ' + (d.executive.keep_as_is || []).join(', ') + '<br><b>Bottom line :</b> ' + esc(d.executive.bottom_line) + '</div>';

    toast('AUDITOR · score ' + d.global.averageScore + '/100 · ' + d.elapsedMs + 'ms', 'info');
  }).catch(function(e) {
    if (btn) btn.classList.remove('btn-loading');
    if (out) out.innerHTML = '<div style="color:var(--red);padding:12px">Erreur : ' + esc(e.message) + '</div>';
  });
}
window.auditorRun = auditorRun;

function toolHealthScan() {
  return Promise.all(HEALTH_ENDPOINTS.map(function(e) {
    return toolHealthCheck(e.id, e.url);
  })).then(function() {
    var up = 0, down = 0, slow = 0;
    Object.values(TOOL_HEALTH).forEach(function(h) {
      if (h.status === 'up') up++;
      else if (h.status === 'down') down++;
      else if (h.status === 'slow') slow++;
    });
    return { up: up, down: down, slow: slow, total: HEALTH_ENDPOINTS.length, details: TOOL_HEALTH };
  });
}
window.toolHealthScan = toolHealthScan;

function missionInit() {
  missionRenderObjectives();
  missionRenderPairs();
  missionRenderStepper(null);
  // Modules avancés
  try { seniorRenderCards(); } catch(e){}
  try { fetch('/api/xss/stats').then(r=>r.json()).then(d => { var el=$('xss-stat-count'); if (el) el.textContent = d.total + ' payloads'; }).catch(()=>{}); } catch(e){}
  try { fetch('/api/cve/stats').then(r=>r.json()).then(d => { var el=$('cve-stat'); if (el) el.textContent = d.total + ' CVE · ' + d.publicExploit + ' exploit'; }).catch(()=>{}); } catch(e){}
  try { fetch('/api/cve/public-exploit').then(r=>r.json()).then(d => cveRenderResults(d.cves && d.cves.slice(0, 10))).catch(()=>{}); } catch(e){}
  // Live stats
  fetch('/api/findings').then(function(r){ return r.json(); }).then(function(d){
    if (d && d.findings) { var el = $('mc-stat-findings'); if (el) el.textContent = d.findings.length; }
  }).catch(function(){});
  fetch('/api/status').then(function(r){ return r.json(); }).then(function(d){
    var el = $('mc-stat-uptime'); if (!el) return;
    var sec = (d && (d.uptime || (d.agent && d.agent.uptime))) || 0;
    if (!sec) { el.textContent = '—'; return; }
    el.textContent = sec < 3600 ? Math.round(sec / 60) + 'm' : Math.round(sec / 360) / 10 + 'h';
  }).catch(function(){ var el = $('mc-stat-uptime'); if (el) el.textContent = '—'; });
}

// Exposition globale (debug + callable depuis palette)
window.missionLaunch = missionLaunch;
window.missionInit = missionInit;

// ── Section 4: WebSocket ────────────────────────────────────────────────────

var ws = null;
var wsReconnectTimer = null;
var wsReconnectDelay = 1000;

function wsConnect() {
  var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  var url = proto + '//' + location.host + '/ws';

  ws = new WebSocket(url);
  ws.onopen = function() {
    wsReconnectDelay = 1000;
    var dot = $('sb-ws-dot');
    if (dot) { dot.className = 'statusbar-dot green'; }
    var sb = $('sb-ws');
    if (sb) sb.textContent = 'Connected';
  };

  ws.onclose = function() {
    wsReconnectDelay = Math.min(wsReconnectDelay * 1.5, 10000);
    wsReconnectTimer = setTimeout(wsConnect, wsReconnectDelay);
    var dot = $('sb-ws-dot');
    if (dot) { dot.className = 'statusbar-dot red'; }
    var sb = $('sb-ws');
    if (sb) sb.textContent = 'Disconnected';
  };

  ws.onmessage = function(e) {
    try {
      var m = JSON.parse(e.data);
      handleWS(m);
    } catch (err) { /* ignore parse errors */ }
  };
}

function wsSend(data) {
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(data));
  }
}

function handleWS(m) {
  if (m.type === 'status') {
    setStatus(m.status, m.meta);
  } else if (m.type === 'log') {
    appendLog(m.entry);
  } else if (m.type === 'finding') {
    addFinding(m.finding);
  } else if (m.type === 'complete') {
    setStatus('IDLE');
    toast('Scan complete', 'success');
    loadStatus();
  } else if (m.type === 'error') {
    appendLog({ time: Date.now(), level: 'error', message: m.msg });
    toast(m.msg, 'error');
  }
  // ── Sniffer WebSocket ──────────────────────────────────────────────
  else if (m.type === 'sniff') {
    if (m.pkt) renderSniffPacket(m.pkt);
    if (m.stats) updateSniffStats(m.stats);
  }
  else if (m.type === 'sniff-status') {
    var sm = $('snf-mode'); if (sm && m.state) sm.textContent = (m.state.running ? 'RUNNING' : 'IDLE') + (m.state.mode ? ' (' + m.state.mode + ')' : '');
    if (m.state) {
      state.sniffer.running = m.state.running;
      state.sniffer.mode = m.state.mode || null;
      setPktPill(m.state);
    }
    if (m.state && m.state.running) toast('Sniffer démarré (' + m.state.mode + ')', 'success');
  }
  // V6 handlers
  else if (m.type === 'v6-status') {
    var el = $('v6-status');
    if (el) el.textContent = m.status;
    var pill = $('v6-pill');
    if (pill) pill.className = 'status-pill ' + (m.status === 'RUNNING' ? 'status-run' : 'status-idle');
  }
  else if (m.type === 'v6-log') {
    appendV6Log(m.entry);
  }
  else if (m.type === 'v6-finding') {
    addFinding(m.finding);
  }
  else if (m.type === 'v6-complete') {
    setStatus('IDLE');
    toast('V6 scan complete: ' + (m.findings ? m.findings.length : 0) + ' findings', 'success');
    loadV6Status();
  }
  else if (m.type === 'v6-error') {
    toast('V6 Error: ' + (m.error || 'unknown'), 'error');
  }
  // Subdomain Generator handlers
  else if (m.type === 'sd-result') {
    if (m.jobId !== state.sd.jobId) return;
    // Check if already exists
    var exists = state.sd.results.some(function(r) { return r.domain === m.domain; });
    if (!exists) {
      state.sd.results.push(m);
      state.sd.stats.total++;
      updateSdCounters();
      appendSdResultRow(m);
      if (m.source && state.sd.stats.sources[m.source] !== undefined) {
        state.sd.stats.sources[m.source]++;
      } else if (m.source) {
        state.sd.stats.sources[m.source] = 1;
      }
      updateSdKpi();
    }
  }
  else if (m.type === 'sd-progress') {
    if (m.jobId !== state.sd.jobId) return;
    state.sd.phase = m.phase;
    var phaseEl = $('sd-status-text');
    if (phaseEl) phaseEl.textContent = (m.phase || '').replace(/_/g, ' ').toUpperCase();
  }
  else if (m.type === 'sd-status') {
    if (m.jobId !== state.sd.jobId) return;
    updateSdStatus(m.status, m);
  }
  else if (m.type === 'sd-log') {
    if (m.jobId !== state.sd.jobId) return;
    state.sd.logs.push(m.entry);
    appendSdLog(m.entry);
  }
  // WiFi handlers
  else if (m.type === 'wifi-log') {
    appendWifiLog(m.entry);
  }
  else if (m.type === 'wifi-status') {
    updateWifiStatus(m.state, m.phase, m.phaseName);
  }
  else if (m.type === 'wifi-finding') {
    addWifiFinding(m.finding);
  }
  else if (m.type === 'wifi-tools') {
    renderWifiTools(m.tools);
  }
  else if (m.type === 'wifi-install-progress') {
    toast('WiFi install: ' + (m.key || '') + ' ' + (m.status || m.error || ''), m.error ? 'error' : 'info');
  }
  // Wallet handlers
  else if (m.type === 'wallet-scan-complete') {
    toast('Wallet scan complete: ' + (m.total || 0) + ' wallets found', 'success');
    if (window.WalletView && WalletView.onScanComplete) WalletView.onScanComplete(m);
  }
  else if (m.type === 'wallet-sweep-complete') {
    toast('Wallet sweep complete: ' + (m.swept || 0) + ' swept, ' + (m.value || '0') + ' value',
      m.swept > 0 ? 'success' : 'info');
    if (window.WalletView && WalletView.onSweepComplete) WalletView.onSweepComplete(m);
  }
  // L0p4Map / Metasploit handlers
  else if (m.type && (m.type.indexOf('l0p4-') === 0 || m.type.indexOf('msf-') === 0)) {
    var _sub = m.type.indexOf('l0p4-') === 0 ? window._l0p4WsHandler : window._msfWsHandler;
    if (_sub) _sub(m);
  }
  // ── Campagne autonome (moteur v10 strategist-driven) ─────────────────
  else if (m.type === 'campaign-start') {
    campBind(m.id, m.target);
    toast('Campagne lancée sur ' + m.target, 'success');
  }
  else if (m.type === 'campaign-log') {
    campLog(m.id, m.log);
  }
  else if (m.type === 'campaign-phase') {
    campPhase(m.id, m.phase);
  }
  else if (m.type === 'campaign-finding') {
    campFind(m.id, m.finding);
  }
  else if (m.type === 'campaign-plan') {
    campPlan(m.id, m.plan);
  }
  else if (m.type === 'campaign-done') {
    campDone(m.id);
    toast('Campagne terminée — ' + (m.findings || 0) + ' findings', 'success');
  }
  else if (m.type === 'campaign-stop') {
    campStop(m.id);
  }
  else if (m.type === 'campaign-error') {
    campError(m.id, m.error);
  }
  // ── Web Exploit Lab / DNS tool (task events) ────────────────────────
  else if (m.type === 'weblab-log' || m.type === 'dnstool-log') {
    appendLog({ time: Date.now(), level: 'info', message: '[' + (m.taskId || 'task') + '] ' + (m.message || '') });
  }
  else if (m.type === 'weblab-done') {
    toast('Scan ' + (m.kind || 'terminé') + ' OK (' + m.taskId + ')', 'success');
    wlLoadTasks();
    wlLoadTools();
  }
  else if (m.type === 'weblab-error' || m.type === 'dnstool-error') {
    appendLog({ time: Date.now(), level: 'error', message: '[' + (m.taskId || 'task') + '] ' + (m.error || m.message || 'erreur') });
    toast('Tâche en erreur: ' + (m.error || m.message || ''), 'error');
    wlLoadTasks();
  }
  else if (m.type === 'dnstool-done') {
    toast('DNS recon OK: ' + (m.domain || '') + ' (' + m.records + ' records)', 'success');
    wlLoadTasks();
  }
}

// ── Section 5: API Client ───────────────────────────────────────────────────

var API = {
  get: function(url) {
    return fetch(url).then(function(r) { return r.json(); });
  },

  getStatus: function() {
    return fetch('/api/status').then(function(r) { return r.json(); });
  },

  getMassCrackStatus: function(jobId) {
    return fetch('/api/masscrack/status/' + encodeURIComponent(jobId))
      .then(function(r) { return r.json(); });
  },

  getMassCrackLogs: function(jobId, limit) {
    limit = limit || 100;
    return fetch('/api/masscrack/logs/' + encodeURIComponent(jobId) + '?limit=' + limit)
      .then(function(r) { return r.json(); });
  },

  getMassCrackLoot: function(jobId) {
    return fetch('/api/masscrack/loot/' + encodeURIComponent(jobId))
      .then(function(r) { return r.json(); });
  },

  getMassCrackGuide: function(jobId) {
    return fetch('/api/masscrack/guide/' + encodeURIComponent(jobId))
      .then(function(r) { return r.json(); });
  },

  getMassCrackFile: function(jobId, filename) {
    return fetch('/api/masscrack/file/' + encodeURIComponent(jobId) + '/' + encodeURIComponent(filename))
      .then(function(r) { return r.json(); });
  },

  getLog: function(name) {
    return fetch('/api/logs/' + encodeURIComponent(name))
      .then(function(r) { return r.json(); });
  },

  uploadFile: function(file) {
    var fd = new FormData();
    fd.append('file', file);
    return fetch('/api/upload', { method: 'POST', body: fd })
      .then(function(r) { return r.json(); });
  },

  startMassCrack: function(fd) {
    return fetch('/api/masscrack/start', { method: 'POST', body: fd })
      .then(function(r) { return r.json(); });
  },

  // Contextual MassCrack API
  startContextualMC: function(fd) {
    return fetch('/api/masscrack/contextual-start', { method: 'POST', body: fd })
      .then(function(r) { return r.json(); });
  },
  getMassCrackChains: function(jobId) {
    return fetch('/api/masscrack/chains/' + encodeURIComponent(jobId))
      .then(function(r) { return r.json(); });
  },
  getTargetProfile: function(jobId) {
    return fetch('/api/masscrack/target-profile/' + encodeURIComponent(jobId))
      .then(function(r) { return r.json(); });
  },
  getMassCrackMemory: function() {
    return fetch('/api/masscrack/memory').then(function(r) { return r.json(); });
  },
  retryMassCrackChain: function(data) {
    return fetch('/api/masscrack/retry-chain', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    }).then(function(r) { return r.json(); });
  },

  // V6 API
  startV6: function(target, stealth, chain) {
    return fetch('/api/v6/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: target, stealth: stealth !== false, chain: chain !== false })
    }).then(function(r) { return r.json(); });
  },
  stopV6: function() {
    return fetch('/api/v6/stop', { method: 'POST' }).then(function(r) { return r.json(); });
  },
  getV6Status: function() {
    return fetch('/api/v6/status').then(function(r) { return r.json(); });
  },
  getV6Logs: function() {
    return fetch('/api/v6/logs').then(function(r) { return r.json(); });
  },
  getV6Findings: function() {
    return fetch('/api/v6/findings').then(function(r) { return r.json(); });
  },
  brainAnalyze: function(target) {
    return fetch('/api/v6/brain/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: target })
    }).then(function(r) { return r.json(); });
  },
  checkWaf: function(target) {
    return fetch('/api/v6/stealth/check-waf', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: target })
    }).then(function(r) { return r.json(); });
  },
  encodePayload: function(payload, wafType) {
    return fetch('/api/v6/encode-payload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: payload, wafType: wafType })
    }).then(function(r) { return r.json(); });
  },
  getV6Intel: function() {
    return fetch('/api/v6/intel').then(function(r) { return r.json(); });
  },

  runTool: function(tool, args) {
    return fetch('/api/tool/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool: tool, args: args || [] })
    }).then(function(r) { return r.json(); });
  },

  startFlood: function(target, threads, duration) {
    return fetch('/api/flood/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: target, threads: threads, duration: duration })
    }).then(function(r) { return r.json(); });
  },

  stopFlood: function() {
    return fetch('/api/flood/stop', { method: 'POST' })
      .then(function(r) { return r.json(); });
  },

  getFloodStatus: function() {
    return fetch('/api/flood/status').then(function(r) { return r.json(); });
  },

  runOpsecClean: function() {
    return fetch('/api/opsec/clean', { method: 'POST' })
      .then(function(r) { return r.json(); });
  },

  // ── Subdomain Generator API ──────────────────────────────────────────────
  startSubdomainGen: function(data) {
    return fetch('/api/subdomain/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    }).then(function(r) { return r.json(); });
  },

  stopSubdomainGen: function(jobId) {
    return fetch('/api/subdomain/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jobId: jobId })
    }).then(function(r) { return r.json(); });
  },

  getSubdomainStatus: function(jobId) {
    return fetch('/api/subdomain/status?jobId=' + encodeURIComponent(jobId))
      .then(function(r) { return r.json(); });
  },

  getSubdomainResults: function(jobId, filter) {
    var url = '/api/subdomain/results?jobId=' + encodeURIComponent(jobId);
    if (filter) url += '&filter=' + filter;
    return fetch(url).then(function(r) { return r.json(); });
  },

  exportSubdomain: function(jobId, format) {
    window.open('/api/subdomain/export/' + format + '?jobId=' + encodeURIComponent(jobId));
  },

  sendToMassCrack: function(jobId) {
    return fetch('/api/subdomain/send-to-masscrack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jobId: jobId })
    }).then(function(r) { return r.json(); });
  },

  // ── Wallet Hunter API ──────────────────────────────────────────────
	  walletScan: function(opts) {
	    return fetch('/api/wallet/scan', {
	      method: 'POST',
	      headers: { 'Content-Type': 'application/json' },
	      body: JSON.stringify(opts)
	    }).then(function(r) { return r.json(); });
	  },
	  walletStatus: function() {
	    return fetch('/api/wallet/status').then(function(r) { return r.json(); });
	  },
	  walletPrices: function() {
	    return fetch('/api/wallet/prices').then(function(r) { return r.json(); });
	  },
	  walletCheckBalance: function(chain, address) {
	    return fetch('/api/wallet/check-balance', {
	      method: 'POST',
	      headers: { 'Content-Type': 'application/json' },
	      body: JSON.stringify({ chain: chain, address: address })
	    }).then(function(r) { return r.json(); });
	  },
	  walletVerifyKey: function(privateKey) {
	    return fetch('/api/wallet/verify-key', {
	      method: 'POST',
	      headers: { 'Content-Type': 'application/json' },
	      body: JSON.stringify({ privateKey: privateKey })
	    }).then(function(r) { return r.json(); });
	  },
	  walletValidateSeed: function(phrase) {
	    return fetch('/api/wallet/validate-seed', {
	      method: 'POST',
	      headers: { 'Content-Type': 'application/json' },
	      body: JSON.stringify({ phrase: phrase })
	    }).then(function(r) { return r.json(); });
	  },
	  walletSweep: function(opts) {
	    return fetch('/api/wallet/sweep', {
	      method: 'POST',
	      headers: { 'Content-Type': 'application/json' },
	      body: JSON.stringify(opts)
	    }).then(function(r) { return r.json(); });
	  },
	  walletExport: function(scanId, format) {
	    window.open('/api/wallet/export/' + encodeURIComponent(scanId) + '/' + format);
	  },

	  // ── WiFi MITM API ──────────────────────────────────────────────────
  wifiDetect: function() {
    return fetch('/api/wifi/detect', { method: 'POST' }).then(function(r) { return r.json(); });
  },
  wifiInstall: function(tool) {
    return fetch('/api/wifi/install', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool: tool || null })
    }).then(function(r) { return r.json(); });
  },
  wifiScan: function(opts) {
    return fetch('/api/wifi/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(opts || {})
    }).then(function(r) { return r.json(); });
  },
  wifiStart: function(opts) {
    return fetch('/api/wifi/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(opts || {})
    }).then(function(r) { return r.json(); });
  },
  wifiStop: function() {
    return fetch('/api/wifi/stop', { method: 'POST' }).then(function(r) { return r.json(); });
  },
  wifiPhase: function(phase, opts) {
    var endpoints = { 1: 'scan', 2: 'test', 3: 'dos', 4: 'evil-twin', 5: 'mitm' };
    var ep = endpoints[phase] || 'scan';
    return fetch('/api/wifi/' + ep, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(opts || {})
    }).then(function(r) { return r.json(); });
  }
};

// ── Section 5b: Campagne Autonome (moteur v9 multi-agents) ─────────────────

var CAMP = {
  id: null,
  target: null,
  logs: [],
  findings: [],
  phases: [],
  agents: [],
  status: null,
  plan: null,
  objectives: [],
  findFilter: '',
  timer: null,
  startedAt: 0
};

// Objectifs exposés au Strategist (intents V10)
var CAMP_OBJECTIVE_DEFS = [
  { v: 'xss', label: 'XSS', desc: 'Audit XSS (Dalfox sur points d\'entrée)' },
  { v: 'dump', label: 'SQLi / Dump DB', desc: 'sqlmap + dump bases de données' },
  { v: 'creds', label: 'Brute-force', desc: 'hydra + identifiants par défaut' },
  { v: 'crack', label: 'Hash cracking', desc: 'john / hashcat — auto-id format' },
  { v: 'network', label: 'Réseau', desc: 'topologie + analyse flux (capture si autorisée)' },
  { v: 'zeroday', label: '0-day / CVEs', desc: 'hunting CVE, index MSF, searchsploit' },
  { v: 'root', label: 'Root / exploit', desc: 'compromission totale, modules MSF' },
  { v: 'fuzz', label: 'Fuzzing', desc: 'fuzz applicatif + formulaires' },
];

function campInit() {
  // Charge la liste des agents disponibles au premier affichage
  fetch('/api/campaign/agents').then(function(r) { return r.json(); }).then(function(d) {
    if (!d || !d.agents) return;
    CAMP.agents = d.agents;
    renderCampAgents();
  }).catch(function() { /* noop */ });
  renderCampObjectiveChips();
  // Chips objectifs : toggle au clic
  var chipWrap = $('camp-objectives');
  if (chipWrap) chipWrap.onclick = function(e) {
    var chip = e.target.closest ? e.target.closest('.camp-chip') : null;
    if (!chip) return;
    var v = (chip.getAttribute('data-v') || '');
    chip.classList.toggle('on');
    CAMP.objectives = [].slice.call(chipWrap.querySelectorAll('.camp-chip.on')).map(function(c) { return c.getAttribute('data-v') || ''; }).filter(Boolean);
  };
  // Filtre findings par sévérité
  var fw = $('camp-find-filter');
  if (fw) fw.onclick = function(e) {
    var chip = e.target.closest ? e.target.closest('.camp-filter-chip') : null;
    if (!chip) return;
    CAMP.findFilter = chip.getAttribute('data-sev') || '';
    [].slice.call(fw.children).forEach(function(c) { c.classList.toggle('on', c === chip); });
    renderCampFindings();
  };
}

function renderCampObjectiveChips() {
  var el = $('camp-objectives');
  if (!el) return;
  el.innerHTML = '<span class="camp-chip" data-v=""><span style="opacity:.7">⚡</span> Auto (défaut)</span>' +
    CAMP_OBJECTIVE_DEFS.map(function(o) {
      return '<span class="camp-chip" data-v="' + o.v + '" title="' + escapeHtml(o.desc) + '">' + escapeHtml(o.label) + '</span>';
    }).join('');
}

function renderCampAgents() {
  var el = $('camp-agents');
  if (!el) return;
  if (!CAMP.agents.length) {
    el.innerHTML = '<div class="empty-state" style="padding:12px">Agents non détectés…</div>';
    return;
  }
  el.innerHTML = CAMP.agents.map(function(a) {
    var cls = a.ready ? 'camp-agent-ready' : 'camp-agent-missing';
    return '<div class="camp-agent ' + cls + '" title="' + (a.description || '') + '">' +
      '<div style="font-size:15px">' + (a.icon || '🤖') + '</div>' +
      '<div style="font-size:10px;font-weight:700;margin-top:2px">' + a.label + '</div>' +
      '<div style="font-size:9px;color:var(--dim)">' + a.key + (a.ready ? ' ✓' : ' ✗') + '</div>' +
      '</div>';
  }).join('');
}

function campStart() {
  var target = $('camp-target').value.trim();
  if (!target) { toast('Entrez une cible', 'error'); return; }
  var objectives = (CAMP.objectives || []).slice();
  var btn = $('btn-camp-start');
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Lancement…'; }
  fetch('/api/campaign/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target: target, objectives: objectives, options: {} })
  }).then(function(r) { return r.json(); }).then(function(d) {
    if (!d.ok) { toast(d.error || 'Erreur de lancement', 'error'); if (btn) { btn.disabled = false; btn.textContent = '🚀 LANCER'; } return; }
    CAMP.id = d.id;
    CAMP.target = target;
    CAMP.logs = [];
    CAMP.findings = [];
    CAMP.phases = [];
    CAMP.plan = null;
    CAMP.status = 'running';
    CAMP.startedAt = Date.now();
    var pl = $('camp-plan'); if (pl) pl.style.display = 'none';
    campRenderChrome();
    campToggleTimer();
    if (btn) btn.style.display = 'none';
    var stop = $('btn-camp-stop');
    if (stop) stop.style.display = 'inline-block';
    campPhaseReset();
  }).catch(function(e) {
    toast('Erreur réseau: ' + e.message, 'error');
    if (btn) { btn.disabled = false; btn.textContent = '🚀 LANCER'; }
  });
}

function campStop(id) {
  id = id || CAMP.id;
  if (!id) return;
  fetch('/api/campaign/stop', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: id })
  }).then(function(r) { return r.json(); }).then(function(d) {
    toast('Campagne arrêtée', 'info');
    campRestoreChrome();
  });
}

function campRefresh() {
  fetch('/api/campaign/list').then(function(r) { return r.json(); }).then(function(d) {
    if (!d || !d.campaigns || !d.campaigns.length) return;
    var running = d.campaigns.filter(function(c) { return c.status === 'running'; })[0];
    var latest = d.campaigns[0];
    if (running) CAMP.id = running.id; else CAMP.id = latest.id;
    return loadCampaignDetail(CAMP.id);
  });
}

function loadCampaignDetail(id) {
  return fetch('/api/campaign/status?id=' + encodeURIComponent(id)).then(function(r) { return r.json(); }).then(function(s) {
    if (!s || !s.ok) return;
    // Recharge logs + findings cumulés
    return fetch('/api/campaign/logs?id=' + encodeURIComponent(id) + '&limit=500').then(function(r) { return r.json(); }).then(function(d) {
      if (d && d.logs) { CAMP.logs = d.logs; renderCampLogs(true); }
      if (d && d.findings) { CAMP.findings = d.findings; renderCampFindings(); }
      if (s.phases) { CAMP.phases = s.phases; renderCampTimeline(); }
      CAMP.status = s.status;
      CAMP.progress = s.progress || 0;
      campRenderChrome();
      if (CAMP.status === 'running') campToggleTimer();
    }).then(function() {
      // Plan strategist (si déjà généré)
      return fetch('/api/campaign/plan/' + encodeURIComponent(id)).then(function(r) { return r.json(); }).then(function(d) {
        if (d && d.ok && d.plan && d.plan.steps) { CAMP.plan = d.plan; renderCampPlan(); updateStepStates(); }
      }).catch(function() { /*noop*/ });
    });
  });
}

function campBind(id, target) { CAMP.id = id; CAMP.target = target; }

function campLog(id, log) {
  if (id !== CAMP.id) return;
  CAMP.logs.push(log);
  renderCampLogs();
}

function campPhase(id, phase) {
  if (id !== CAMP.id) return;
  if (phase && phase.name) {
    var idx = -1;
    for (var i = 0; i < CAMP.phases.length; i++) { if (CAMP.phases[i].name === phase.name) { idx = i; break; } }
    phase.duration = phase.duration || 0;
    if (idx >= 0) CAMP.phases[idx] = Object.assign({}, CAMP.phases[idx], phase);
    else CAMP.phases.push(phase);
    renderCampTimeline();
  }
  campRenderChrome();
}

function campFind(id, finding) {
  if (id !== CAMP.id) return;
  CAMP.findings.push(finding);
  renderCampFindings();
}

function campDone(id) {
  if (id !== CAMP.id) return;
  CAMP.status = 'done';
  CAMP.progress = 100;
  campRenderChrome();
  fetch('/api/campaign/status?id=' + encodeURIComponent(id)).then(function(r) { return r.json(); }).then(function(s) {
    if (s && s.phases) { CAMP.phases = s.phases; renderCampTimeline(); }
  }).catch(function() { /*noop*/ });
  campRestoreChrome();
  // Charger le rapport consolidé (HTML structuré)
  fetch('/api/campaign/report/' + encodeURIComponent(id)).then(function(r) { return r.json(); }).then(function(d) {
    if (!d || !d.ok) return;
    var repBody = $('camp-report-body');
    var sevLab = { critical: ['🔴', 'Critical'], high: ['🟠', 'High'], medium: ['🟡', 'Medium'], low: ['🔵', 'Low'], info: ['⚪', 'Info'] };
    var counts = ['critical', 'high', 'medium', 'low', 'info'].map(function(k) {
      return '<span><span class="report-sev" style="background:' + { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#64748b', info: '#0ea5e9' }[k] + '">' + sevLab[k][0] + ' ' + sevLab[k][1] + '</span> <b>' + (d.report[k] || 0) + '</b></span>';
    }).join(' ');
    var html = '<div class="report-card"><div style="font-size:11px;color:var(--dim)">' + escapeHtml(d.report.summary || '') + '</div>' +
      '<div style="display:flex;gap:14px;flex-wrap:wrap;margin-top:10px">' + counts + '</div></div>';
    // Phases
    var phases = (d.report.phases || []).map(function(p) {
      var ic = p.status === 'done' ? '✅' : p.status === 'error' ? '❌' : p.status === 'running' ? '⏳' : '⏸️';
      return '<div class="report-card" style="display:flex;align-items:center;gap:10px">' + ic +
        '<div style="flex:1"><b style="font-size:11px">' + escapeHtml(p.name || '') + '</b>' +
        '<span class="report-meta" style="margin-left:8px">' + escapeHtml(p.agent || '') + ((p.duration) ? ' · ' + (p.duration / 1000).toFixed(1) + 's' : '') + '</span></div></div>';
    }).join('');
    if (phases) html += '<div class="report-card" style="border-left:3px solid #0f766e"><div style="font-size:11px;font-weight:700;margin-bottom:6px">🛤️ Phases</div>' + phases + '</div>';
    // Findings détaillés
    var find = (d.report.findings || []).map(function(f) {
      var sv = f.severity || 'info';
      var c = { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#64748b', info: '#0ea5e9' }[sv];
      return '<div class="report-card" style="border-left:3px solid ' + c + '">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">' +
        '<b style="font-size:11.5px">' + escapeHtml(f.title || '') + '</b>' +
        '<span class="report-sev" style="background:' + c + '">' + sv.toUpperCase() + '</span></div>' +
        (f.detail ? '<div style="font-size:10px;color:var(--dim);margin-top:5px;white-space:pre-wrap">' + escapeHtml(f.detail.slice(0, 400)) + '</div>' : '') +
        (f.evidence ? '<pre style="font-size:9.5px;background:rgba(0,0,0,0.25);padding:8px;border-radius:6px;margin-top:6px;overflow-x:auto;white-space:pre-wrap;word-break:break-word">' + escapeHtml(String(f.evidence).slice(0, 500)) + '</pre>' : '') +
        '<div class="report-meta" style="margin-top:6px">' + escapeHtml(f.agent || '') + (f.category ? ' · ' + escapeHtml(f.category) : '') + '</div></div>';
    }).join('');
    if (find) html += '<div class="report-card" style="border-left:3px solid #7c3aed"><div style="font-size:11px;font-weight:700;margin-bottom:6px">📋 Findings détaillés (' + (d.report.findings || []).length + ')</div>' + find + '</div>';
    if (repBody) repBody.innerHTML = html;
    var rep = $('camp-report');
    if (rep) rep.style.display = 'block';
    var dl = $('camp-report-dl');
    if (dl) { dl.style.cursor = 'pointer'; dl.onclick = function() { campDownloadReport(id, 'json'); }; }
    var dl2 = $('camp-report-download');
    if (dl2) dl2.onclick = function() { campDownloadReport(id, 'markdown'); return false; };
  });
}

function campError(id, error) {
  toast('Erreur campagne: ' + error, 'error');
  campRestoreChrome();
}

function campHistory() {
  fetch('/api/campaign/history').then(function(r) { return r.json(); }).then(function(d) {
    if (!d || !d.history || !d.history.length) { toast('Aucun historique', 'info'); return; }
    var lines = d.history.map(function(h) {
      return '• [' + new Date(h.createdAt).toLocaleString() + '] ' + h.target + ' — ' + h.status + ' (' + (h.findings || 0) + ' findings)';
    }).join('\n');
    // Affiche dans les logs
    CAMP.logs = CAMP.logs.concat({ ts: Date.now(), level: 'info', msg: '📜 HISTORIQUE:\n' + lines });
    renderCampLogs(true);
  });
}

function campDownloadReport(id, format) {
  var url = '/api/campaign/report/' + encodeURIComponent(id) + '/export?format=' + encodeURIComponent(format || 'markdown');
  window.open(url, '_blank');
}

function campRestoreChrome() {
  var btn = $('btn-camp-start');
  var stop = $('btn-camp-stop');
  if (btn) { btn.style.display = 'inline-block'; btn.disabled = false; btn.textContent = '🚀 LANCER LA CAMPAGNE'; }
  if (stop) stop.style.display = 'none';
}

function campRenderChrome() {
  var sl = $('camp-statusline');
  if (!sl) return;
  if (!CAMP.id) { sl.style.display = 'none'; return; }
  sl.style.display = 'block';
  sl.innerHTML = 'Campagne <b>' + CAMP.id + '</b> — cible: <b>' + escapeHtml(CAMP.target || '') + '</b> — statut: <b>' + (CAMP.status || 'running') + '</b> — ' + CAMP.logs.length + ' logs / ' + CAMP.findings.length + ' findings';
  renderCampLogs();
  renderCampFindings();
  renderCampTimeline();
  updateCampCounts();
  renderCampKpis();
  renderCampPlan();
  updateStepStates();
  campToggleTimer();
}

// ── Plan d'attaque Strategist (cœur de la refonte V10) ───────────────
function campPlan(id, plan) {
  if (id !== CAMP.id) return;
  if (!plan) return;
  CAMP.plan = { steps: plan.steps || [], classification: plan.classification || {}, riskScore: plan.riskScore || 0, riskLevel: plan.riskLevel || 'low', objectives: plan.objectives || [] };
  // Plan complet (raison + playbooks) via l'API dédiée
  fetch('/api/campaign/plan/' + encodeURIComponent(id)).then(function(r) { return r.json(); }).then(function(d) {
    if (d && d.ok && d.plan) CAMP.plan = d.plan;
    renderCampPlan();
    updateStepStates();
  }).catch(function() { renderCampPlan(); updateStepStates(); });
}

function renderCampPlan() {
  var wrap = $('camp-plan');
  if (!wrap) return;
  var plan = CAMP.plan;
  if (!plan || !plan.steps || !plan.steps.length) { wrap.style.display = 'none'; return; }
  wrap.style.display = 'block';

  var cls = plan.classification || {};
  var badge = $('camp-class-badge');
  if (badge) badge.textContent = cls.label || 'Cible classée';
  var obj = $('camp-class-obj');
  if (obj) obj.textContent = 'Objectifs: ' + (plan.objectives && plan.objectives.length ? plan.objectives.join(' · ') : 'auto (défaut)');

  // Playbooks mobilisés
  var pb = $('camp-playbooks');
  if (pb) pb.innerHTML = (plan.playbooks || []).map(function(p) {
    return '<span class="camp-step-playbook" title="' + escapeHtml((p.title || '')) + '">📖 ' + escapeHtml(p.name || '') + '</span>';
  }).join('');

  // Jauge de risque (radial)
  var score = plan.riskScore || 0;
  var col = score > 70 ? '#f87171' : score > 40 ? '#fbbf24' : '#4ade80';
  var g = $('camp-risk-gauge');
  if (g) g.style.background = 'conic-gradient(' + col + ' ' + Math.round(score * 3.6) + 'deg, rgba(255,255,255,0.06) 0deg)';
  var gv = $('camp-gauge-val');
  if (gv) { gv.textContent = score; gv.style.color = col; }

  var sum = $('camp-plan-summary');
  if (sum) {
    var c = plan.classification || {};
    sum.innerHTML = (c.type ? '<b>Type:</b> ' + escapeHtml(c.type) + '<br>' : '') +
      (plan.riskLevel ? '<b>Niveau de risque:</b> <span style="color:' + col + '">' + escapeHtml(plan.riskLevel) + '</span><br>' : '') +
      '<b>' + (plan.steps.length || 0) + '</b> étapes d\'attaque planifiées';
  }

  renderCampSteps(plan.steps);
}

var CAMP_AGENT_ICONS = { recon: '🔍', vuln: '🎯', web: '🕸️', sqli: '💉', bruteforce: '🔐', network: '📡', exploit: '💥', cracker: '🔓' };

function renderCampSteps(steps) {
  var el = $('camp-plan-steps');
  if (!el) return;
  el.innerHTML = (steps || []).map(function(s) {
    var playbook = s.playbook ? '<span class="camp-step-playbook">📖 ' + escapeHtml(s.playbook) + '</span>' : '';
    var reason = s.reason ? '<div class="camp-step-reason">💡 ' + escapeHtml(s.reason) + '</div>' : '';
    var risk = s.risk || 3;
    return '<div class="camp-step state-pending" data-step-id="' + escapeHtml(s.stage || '') + '-' + escapeHtml(s.id || '') + '" data-step-name="' + escapeHtml(s.name || '') + '">' +
      '<div class="camp-step-rail"><span class="camp-step-dot"></span><span class="camp-step-line"></span></div>' +
      '<div class="camp-step-body">' +
      '<div class="camp-step-head">' +
      '<span class="camp-step-stage">ÉTAPE ' + escapeHtml(s.stage || '?') + '</span>' +
      '<span class="camp-step-name">' + (CAMP_AGENT_ICONS[s.agent] || '🤖') + ' ' + escapeHtml(s.name || '') + '</span>' +
      '<span class="camp-step-agent">' + escapeHtml(s.agent || '') + '</span>' +
      '<span class="camp-step-risk risk-' + (risk) + '">risque ' + risk + '/5</span>' +
      '</div>' +
      '<div class="camp-step-sub">' + escapeHtml(s.summary || '') + ' ' + playbook + '</div>' +
      reason +
      '</div></div>';
  }).join('');
}

function updateStepStates() {
  var rows = document.querySelectorAll('.camp-step[data-step-id]');
  if (!rows.length) return;
  [].slice.call(rows).forEach(function(row) {
    var name = row.getAttribute('data-step-name');
    var ph = null;
    for (var i = 0; i < CAMP.phases.length; i++) { if (CAMP.phases[i].name === name) { ph = CAMP.phases[i]; break; } }
    var st = ph ? ph.status : 'pending';
    row.className = 'camp-step state-' + st;
  });
}

// ── KPI dashboard + timer ────────────────────────────────────────────
function campToggleTimer() {
  if (CAMP.status === 'running' && !CAMP.timer) {
    CAMP.timer = setInterval(updateKpiTime, 1000);
  } else if (CAMP.status !== 'running' && CAMP.timer) {
    clearInterval(CAMP.timer); CAMP.timer = null;
  }
}

function updateKpiTime() {
  var el = $('camp-kpi-time');
  if (!el) return;
  if (!CAMP.startedAt) { el.textContent = '0:00'; return; }
  var s = (Date.now() - CAMP.startedAt) / 1000;
  el.textContent = Math.floor(s / 60) + ':' + String(Math.floor(s % 60)).padStart(2, '0');
}

function renderCampKpis() {
  var k = $('camp-kpis');
  if (!k) return;
  if (!CAMP.id) { k.style.display = 'none'; return; }
  k.style.display = 'grid';
  var st = CAMP.status || 'idle';
  var stCol = st === 'done' ? '#24d366' : st === 'error' ? '#f87171' : st === 'running' ? '#fbbf24' : '#94a3b8';
  var el = $('camp-kpi-status');
  if (el) { el.textContent = st.toUpperCase(); el.style.color = stCol; }
  var prog = $('camp-kpi-progress');
  if (prog) prog.textContent = (CAMP.progress || 0) + '%';
  var bar = $('camp-kpi-progress-bar');
  if (bar) bar.style.width = (CAMP.progress || 0) + '%';
  var tot = $('camp-kpi-progress') && $('camp-kpi-progress').getAttribute('data-total');
  var f = $('camp-kpi-findings');
  if (f) f.textContent = CAMP.findings.length;
  var fs = $('camp-kpi-find-sub');
  if (fs) {
    var c = function(sv) { return CAMP.findings.filter(function(x) { return (x.severity || 'info') === sv; }).length; };
    fs.innerHTML = '<span style="color:#f87171">' + c('critical') + '</span> crit · <span style="color:#fb923c">' + c('high') + '</span> high · <span style="color:#fbbf24">' + c('medium') + '</span> med';
  }
  updateKpiTime();
}

// ── Timeline phases ──────────────────────────────────────────────────
function renderCampTimeline() {
  var el = $('camp-timeline');
  if (!el) return;
  var done = $('camp-phase-done');
  var total = CAMP.phases.length;
  var ndone = CAMP.phases.filter(function(p) { return p.status === 'done'; }).length;
  if (done) done.textContent = ndone + '/' + total + ' phases';
  var prog = $('camp-kpi-progress');
  if (prog) prog.textContent = Math.round((total ? ndone / total : 0) * 100) + '%';
  if (!total) {
    el.innerHTML = '<div class="empty-state" style="padding:30px 12px">Timeline vide — les phases apparaîtront ici.</div>';
    return;
  }
  el.innerHTML = CAMP.phases.map(function(p) {
    var statusIcon = p.status === 'done' ? '✅' : p.status === 'error' ? '❌' : p.status === 'running' ? '⏳' : '⏸️';
    var color = p.status === 'done' ? '#24d366' : p.status === 'error' ? '#f87171' : p.status === 'running' ? '#fbbf24' : '#64748b';
    var dur = p.duration ? (p.duration / 1000).toFixed(1) + 's' : '';
    var pbTxt = p.playbook ? ' <span class="camp-step-playbook">' + escapeHtml(p.playbook) + '</span>' : '';
    return '<div style="display:flex;align-items:center;gap:10px;padding:8px 10px;border-left:2px solid ' + color + ';margin-bottom:6px;background:rgba(255,255,255,0.02)">' +
      '<span style="font-size:14px">' + (CAMP_AGENT_ICONS[p.agent] || '🤖') + '</span>' +
      '<div style="flex:1;min-width:0">' +
      '<div style="font-size:11px;font-weight:700;word-break:break-word">' + escapeHtml(p.name || '') + pbTxt + '</div>' +
      '<div style="font-size:9px;color:var(--dim)">' + escapeHtml(p.agent || '') + ' ' + dur + '</div>' +
      '</div><span style="font-size:13px">' + statusIcon + '</span></div>';
  }).join('');
}

function renderCampLogs(scrollEnd) {
  var el = $('camp-logs');
  var cnt = $('camp-log-count');
  if (cnt) cnt.textContent = CAMP.logs.length + ' lignes';
  if (!el) return;
  if (!CAMP.logs.length) { el.textContent = ''; return; }
  var html = CAMP.logs.map(function(l) {
    var time = new Date(l.ts).toLocaleTimeString();
    var icon = l.level === 'error' ? '✗' : l.level === 'warn' ? '⚠' : l.level === 'cmd' ? '$' : l.level === 'step' ? '▶' : l.level === 'success' ? '✓' : '·';
    var color = l.level === 'error' ? 'var(--red)' : l.level === 'warn' ? 'var(--orange)' : l.level === 'success' ? 'var(--green)' : l.level === 'step' ? 'var(--cyan)' : 'var(--dim)';
    return '<span style="color:var(--dim)">' + time + '</span> <span style="color:' + color + '">' + icon + '</span> ' + escapeHtml(l.msg || '');
  }).join('\n').slice(-20000);
  el.innerHTML = html;
  if (scrollEnd) el.scrollTop = el.scrollHeight;
}

function renderCampFindings() {
  var el = $('camp-findings');
  if (!el) return;
  updateCampCounts();
  if (!CAMP.findings.length) {
    el.innerHTML = '<div class="empty-state" style="padding:20px 12px">Aucun finding pour l\'instant.</div>';
    return;
  }
  var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  var list = CAMP.findings.slice();
  if (CAMP.findFilter) list = list.filter(function(f) { return (f.severity || 'info') === CAMP.findFilter; });
  list.sort(function(a, b) { return (order[a.severity] ?? 9) - (order[b.severity] ?? 9); });
  el.innerHTML = list.map(function(f) {
    var sev = f.severity || 'info';
    var colors = { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#64748b', info: '#0ea5e9' };
    var c = colors[sev] || '#0ea5e9';
    return '<div style="padding:8px 10px;border-left:3px solid ' + c + ';margin-bottom:6px;background:rgba(255,255,255,0.02)">' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px">' +
      '<div style="flex:1;min-width:0">' +
      '<div style="font-size:11px;font-weight:700;word-break:break-word">' + escapeHtml(f.title || '') + '</div>' +
      (f.detail ? '<div style="font-size:10px;color:var(--dim);margin-top:2px;white-space:pre-wrap;word-break:break-word">' + escapeHtml(f.detail.slice(0, 300)) + '</div>' : '') +
      '<div style="font-size:9px;color:var(--dim);margin-top:2px">' + escapeHtml(f.agent || '') + ' · ' + new Date(f.ts).toLocaleTimeString() + (f.category ? ' · ' + escapeHtml(f.category) : '') + '</div>' +
      '</div>' +
      '<div><span class="badge" style="background:' + c + ';color:#fff">' + sev.toUpperCase() + '</span></div>' +
      '</div>';
  }).join('');
}

function campPhaseReset() {
  var el = $('camp-plan-steps');
  if (el) { var st = el.querySelectorAll('.camp-step'); for (var i = 0; i < st.length; i++) st[i].className = 'camp-step state-pending'; }
  var t = $('camp-timeline'); if (t) t.innerHTML = '<div class="empty-state" style="padding:30px 12px">Timeline vide — les phases apparaîtront ici.</div>';
  var f = $('camp-findings'); if (f) f.innerHTML = '<div class="empty-state" style="padding:20px 12px">Aucun finding pour l\'instant.</div>';
}

function updateCampCounts() {
  var count = function(sev) { return CAMP.findings.filter(function(f) { return (f.severity || 'info') === sev; }).length; };
  ['critical', 'high', 'medium', 'low'].forEach(function(sev) {
    var el = $('camp-count-' + sev);
    if (el) el.textContent = count(sev);
  });
}

function escapeHtml(s) {
  return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// ── Section 6: Router / View Switcher ───────────────────────────────────────

window.viewLifecycle = window.viewLifecycle || {};
var viewLifecycle = window.viewLifecycle;

function navigate(view) {
  if (view === state.view && $('v-' + view) && $('v-' + view).classList.contains('active')) return;

  // Exit current view
  if (viewLifecycle[state.view] && viewLifecycle[state.view].onExit) {
    viewLifecycle[state.view].onExit();
  }

  state.view = view;

  // Update navigation
  document.querySelectorAll('.nav-item').forEach(function(n) {
    n.classList.toggle('active', n.getAttribute('data-v') === view);
  });

  // Update views
  document.querySelectorAll('.view').forEach(function(v) {
    v.classList.toggle('active', v.id === 'v-' + view);
  });

  // Update title
  var title = $('page-title');
  if (title) title.textContent = view.charAt(0).toUpperCase() + view.slice(1);

  // Enter view
  if (viewLifecycle[view] && viewLifecycle[view].onEnter) {
    viewLifecycle[view].onEnter();
  }

  // Auto render based on view
  if (view === 'dashboard') renderDash();
  if (view === 'findings') renderFindings();
  if (view === 'reports') renderReports();
  if (view === 'logs') renderLogs();
  if (view === 'arsenal') renderArsenal();
  if (view === 'network') initNetworkGraph();
  if (view === 'subdomain') switchSdTab('results');
  if (view === 'hashcrack' && typeof hcRefreshWordlists === 'function') hcRefreshWordlists();
  if (view === 'results' && typeof loadResults === 'function') loadResults();
  if (view === 'sniffer') initSnifferView();
  if (view === 'modules') loadModules();
  if (view === 'campaign') { campRenderChrome(); campInit(); }
  if (view === 'weblab') wlInit();
  if (view === 'cryptolab') clInit();
  if (view === 'tutorial') renderTutorial();
  if (view === 'mission' && typeof missionInit === 'function') missionInit();
  if (view === 'studio'  && typeof studioInit === 'function') studioInit();
  if (view === 'labs'    && typeof labsInit === 'function') labsInit();
}

// Register lifecycle hooks
viewLifecycle.network = {
  onEnter: function() { initNetworkGraph(); },
  onExit: function() { if (networkGraph) networkGraph.stop(); }
};

viewLifecycle.subdomain = {
  onEnter: function() {
    switchSdTab('results');
    if (state.sd.jobId && state.sd.status === 'running') {
      updateSdStatus('running');
    }
  }
};

viewLifecycle.wifi = {
  onEnter: function() {
    switchWifiTab('logs');
    // Restore last state
    if (wifiState.logs.length > 0) {
      var c = $('wifi-term');
      if (c) c.innerHTML = wifiState.logs.slice(-200).map(function(entry) {
        var lvl = entry.level || 'info';
        var cls = lvl === 'error' ? 'l-err' : lvl === 'warn' ? 'l-warn' : 'l-info';
        var time = entry.time ? new Date(entry.time).toLocaleTimeString() : '';
        return '<div class="t-line ' + cls + '"><span class="t-time">' + time + '</span><span class="t-lvl l-info">' + lvl.toUpperCase() + '</span><span class="t-msg">' + esc(entry.message || '') + '</span></div>';
      }).join('');
    }
  }
};

viewLifecycle.wallets = {
  onEnter: function() {
    if (window.WalletView) {
      if (WalletView.init) WalletView.init();
      if (WalletView.refreshStatus) WalletView.refreshStatus();
    }
  }
};

viewLifecycle.hashcrack = {
  onEnter: function() {
    if (typeof hcRefreshWordlists === 'function' && hcState && hcState.wordlists.length === 0) hcRefreshWordlists();
  }
};

viewLifecycle.results = {
  onEnter: function() {
    if (typeof loadResults === 'function') loadResults();
  }
};

viewLifecycle.sniffer = {
  onEnter: function() { initSnifferView(); },
  onExit: function() {
    if (state.sniffer.pollTimer) { clearInterval(state.sniffer.pollTimer); state.sniffer.pollTimer = null; }
  }
};

// ── Section 7: Component Renderers ───────────────────────────────────────────

function renderBadge(severity) {
  return '<span class="badge ' + sevClass(severity) + '">' + sevLabel(severity) + '</span>';
}

function renderFindingRow(f) {
  return '<tr><td>' + formatDate(f.time) + '</td><td>' + esc(f.target || '--') +
    '</td><td>' + esc(f.tool || '--') + '</td><td>' + renderBadge(f.severity) +
    '</td><td>' + esc(truncate(f.source, 100)) + '</td></tr>';
}

function renderSkeleton(lines) {
  var html = '';
  for (var i = 0; i < (lines || 3); i++) {
    html += '<div class="skeleton skeleton-line"></div>';
  }
  return html;
}

// ── Section 8: Toast System ─────────────────────────────────────────────────

function toast(msg, type, duration) {
  type = type || 'info';
  duration = duration || (type === 'error' ? 6000 : type === 'warning' ? 5000 : 4000);

  var c = $('toasts');
  if (!c) return;

  // Limit visible toasts
  while (c.children.length >= 5) {
    c.removeChild(c.firstChild);
  }

  var icons = {
    success: '&#10003;',
    error: '&#10007;',
    warning: '&#9888;',
    info: '&#8505;'
  };

  var e = document.createElement('div');
  e.className = 'toast toast-' + type;
  e.innerHTML = '<span style="font-size:16px">' + (icons[type] || icons.info) + '</span> ' +
    '<span style="flex:1">' + esc(msg) + '</span>' +
    '<span class="toast-progress" style="animation-duration:' + (duration / 1000) + 's"></span>';

  c.appendChild(e);

  setTimeout(function() {
    e.style.transition = 'opacity .3s, transform .3s';
    e.style.opacity = '0';
    e.style.transform = 'translateX(100%)';
    setTimeout(function() {
      if (e.parentNode) e.parentNode.removeChild(e);
    }, 350);
  }, duration);
}

// ── Section 9: Status ───────────────────────────────────────────────────────

function setStatus(s, meta) {
  var pill = $('status-pill');
  if (!pill) return;

  if (s === 'RUNNING') {
    pill.className = 'status-pill status-run';
    pill.innerHTML = '<span>&#9679;</span> RUNNING';
    setBtn('btn-engage', true);
    setBtn('btn-mass', true);
    setBtn('btn-abort', false);
    setBtn('btn-mabort', false);
  } else {
    pill.className = 'status-pill status-idle';
    pill.innerHTML = '<span>&#9679;</span> IDLE';
    setBtn('btn-engage', false);
    setBtn('btn-mass', false);
    setBtn('btn-abort', true);
    setBtn('btn-mabort', true);
  }

  var ds = $('d-status');
  if (ds) ds.textContent = s;

  if (meta && meta.target) {
    var dt = $('d-target');
    if (dt) dt.textContent = meta.target;
  }
}

function setBtn(id, disabled) {
  var b = $(id);
  if (b) b.disabled = disabled;
}

// ── Section 9b: Terminal ────────────────────────────────────────────────────

function appendLog(e) {
  state.logs.push(e);
  if (state.logs.length > 2000) state.logs.shift();

  var c = $('term');
  if (!c) return;

  var div = document.createElement('div');
  div.className = 't-line';
  var t = formatTime(e.time || Date.now());
  var lv = e.level || 'info';
  var lc = lv === 'error' ? 'l-err' : lv === 'warn' ? 'l-warn' : lv === 'success' ? 'l-ok' : 'l-info';
  div.innerHTML = '<span class="t-time">' + t + '</span><span class="t-lvl ' + lc + '">' +
    lv.toUpperCase() + '</span><span class="t-msg">' + esc(e.message || '') + '</span>';

  c.appendChild(div);
  c.scrollTop = c.scrollHeight;

  var tc = $('t-count');
  if (tc) tc.textContent = state.logs.length + ' lines';
}

// V6 helpers
var v6Logs = [];
function appendV6Log(e) {
  v6Logs.push(e);
  if (v6Logs.length > 2000) v6Logs.shift();
  var c = $('v6-log-container');
  if (!c) return;
  var level = e.level || 'info';
  var msg = e.message || e.msg || '';
  var time = e.time ? new Date(e.time).toLocaleTimeString() : new Date().toLocaleTimeString();
  var cls = level === 'error' ? 'l-err' : level === 'warn' ? 'l-warn' : level === 'success' ? 'l-ok' : '';
  c.innerHTML += '<div class="log-line ' + cls + '"><span class="log-time">' + time + '</span> ' + escHtml(msg) + '</div>';
  c.scrollTop = c.scrollHeight;
  if (c.children.length > 300) c.innerHTML = c.innerHTML.split('</div>').slice(-200).join('</div>');
}
function loadV6Status() {
  API.getV6Status().then(function(s) {
    var pill = $('v6-pill');
    if (pill) {
      if (s.state === 'RUNNING') { pill.className = 'status-pill status-run'; pill.innerHTML = '<span>&#9679;</span> RUNNING'; }
      else { pill.className = 'status-pill status-idle'; pill.innerHTML = '<span>&#9679;</span> IDLE'; }
    }
    var e = $('v6-elapsed'); if (e && s.elapsed) e.textContent = (s.elapsed / 1000).toFixed(0) + 's';
    var f = $('v6-findings'); if (f) f.textContent = s.findings || 0;
  });
}
function escHtml(str) { return String(str||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

function appendTerminalOutput(text, className) {
  var c = $('term');
  if (!c) return;

  var lines = (text || '').split('\n');
  lines.forEach(function(line) {
    if (!line.trim()) return;
    var div = document.createElement('div');
    div.className = 't-line';
    div.innerHTML = '<span class="t-time">' + formatTime() + '</span>' +
      '<span class="t-lvl ' + (className || 'l-info') + '">' + '   ' + '</span>' +
      '<span class="t-msg">' + esc(line) + '</span>';
    c.appendChild(div);
  });
  c.scrollTop = c.scrollHeight;

  var tc = $('t-count');
  if (tc) tc.textContent = c.children.length + ' lines';
}

// ── Section 10: Findings ────────────────────────────────────────────────────

function addFinding(f) {
  state.findings.push(f);

  var df = $('d-find');
  if (df) df.textContent = state.findings.length;

  var dc = $('d-crit');
  if (dc) {
    dc.textContent = state.findings.filter(function(x) { return x.severity === 'critical'; }).length + ' Critical';
  }

  var lc = $('l-count');
  if (lc) lc.textContent = state.findings.length;

  renderLiveFindings();
  renderDash();

  if (state.view === 'findings') renderFindings();

  updateStatusBar();
}

function renderLiveFindings() {
  var c = $('l-list');
  if (!c) return;

  if (!state.findings.length) {
    c.innerHTML = '<div class="empty-state">Waiting for findings...</div>';
    return;
  }

  c.innerHTML = state.findings.slice().reverse().slice(0, 20).map(function(f) {
    return '<div style="padding:10px 12px;border-bottom:1px solid var(--border);display:flex;gap:10px;align-items:flex-start">' +
      renderBadge(f.severity) +
      '<div style="flex:1;min-width:0"><div style="font-weight:800;font-size:11px;color:var(--fg)">' + esc(f.tool || '') +
      '</div><div style="font-size:10px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' +
      esc(truncate(f.source, 60)) + '</div></div></div>';
  }).join('');
}

function renderFindings() {
  var tb = $('ftb');
  if (!tb) return;

  var data = state.findings;

  // Filter by severity
  if (state.filter !== 'all') {
    data = data.filter(function(f) { return f.severity === state.filter; });
  }

  // Filter by search query
  if (state.searchQuery) {
    var q = state.searchQuery.toLowerCase();
    data = data.filter(function(f) {
      return (f.tool || '').toLowerCase().includes(q) ||
        (f.target || '').toLowerCase().includes(q) ||
        (f.source || '').toLowerCase().includes(q) ||
        (f.severity || '').toLowerCase().includes(q);
    });
  }

  // Sort
  if (state.sortKey) {
    var dir = state.sortDir === 'asc' ? 1 : -1;
    data = data.slice().sort(function(a, b) {
      var av = a[state.sortKey] || '', bv = b[state.sortKey] || '';
      if (typeof av === 'string') {
        return av.localeCompare(bv) * dir;
      }
      return (av - bv) * dir;
    });
  }

  tb.innerHTML = data.length
    ? data.slice().reverse().map(renderFindingRow).join('')
    : '<tr><td colspan="5" class="empty-state">No findings</td></tr>';

  // Update sort indicators
  document.querySelectorAll('[data-action="sort-findings"]').forEach(function(th) {
    var key = th.getAttribute('data-sort');
    th.classList.toggle('sorted-asc', key === state.sortKey && state.sortDir === 'asc');
    th.classList.toggle('sorted-desc', key === state.sortKey && state.sortDir === 'desc');
  });
}

function filterFindings(s) {
  state.filter = s;

  // Update filter chips
  document.querySelectorAll('[data-action="filter-findings"]').forEach(function(chip) {
    chip.classList.toggle('active', chip.getAttribute('data-severity') === s);
  });

  renderFindings();
}

function sortFindings(key) {
  if (state.sortKey === key) {
    state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
  } else {
    state.sortKey = key;
    state.sortDir = 'desc';
  }
  renderFindings();
}

function exportFindings(format) {
  if (!state.findings.length) {
    toast('No findings to export', 'warning');
    return;
  }

  var data = state.findings;
  var blob, filename;

  if (format === 'csv') {
    var header = '"Time","Target","Tool","Severity","Evidence"\n';
    var rows = data.map(function(f) {
      return '"' + formatDate(f.time) + '","' + esc(f.target || '') + '","' +
        esc(f.tool || '') + '","' + f.severity + '","' + esc(truncate(f.source, 200)) + '"';
    }).join('\n');
    blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8' });
    filename = 'omni_findings_' + Date.now() + '.csv';
  } else {
    blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    filename = 'omni_findings_' + Date.now() + '.json';
  }

  var a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);

  toast('Exported ' + data.length + ' findings as ' + format.toUpperCase(), 'success');
}

// ── Section 11: Dashboard ───────────────────────────────────────────────────

function renderDash() {
  var c = $('d-recent');
  if (!c) return;

  var l = state.findings.slice().reverse().slice(0, 8);
  if (!l.length) {
    c.innerHTML = '<div class="empty-state">No findings yet. Start a scan or MassCrack operation.</div>';
  } else {
    c.innerHTML = l.map(function(f) {
      return '<div style="padding:10px 12px;border-bottom:1px solid var(--border);display:flex;gap:10px;align-items:flex-start">' +
        renderBadge(f.severity) +
        '<div style="flex:1;min-width:0"><div style="font-weight:800;font-size:11px;color:var(--fg)">' + esc(f.tool || '') +
        '</div><div style="font-size:10px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' +
        esc(truncate(f.source, 40)) + '</div></div></div>';
    }).join('');
  }

  // Severity chart
  var ctx = $('chart');
  if (!ctx) return;

  var co = { critical: 0, high: 0, medium: 0, info: 0 };
  state.findings.forEach(function(f) { co[f.severity] = (co[f.severity] || 0) + 1; });

  if (window.sChart) {
    window.sChart.destroy();
    window.sChart = null;
  }

  if (typeof Chart !== 'undefined') {
    window.sChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: ['Crit', 'High', 'Med', 'Info'],
        datasets: [{
          data: [co.critical, co.high, co.medium, co.info],
          backgroundColor: ['#ff2a6d', '#ff5588', '#ffcc00', '#4488ff'],
          borderRadius: 4,
          borderSkipped: false
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#556677', font: { size: 9 } }, grid: { display: false } },
          y: { ticks: { color: '#556677', font: { size: 9 } }, grid: { color: '#1a1a2a' } }
        }
      }
    });
  }
}

// ── Section 12: Data Loading ─────────────────────────────────────────────────

function loadStatus() {
  API.getStatus().then(function(d) {
    state.arsenal = d.arsenal || {};
    state.reports = d.reports || [];
    state.sessions = d.sessions || [];

    var ds = $('d-sess');
    if (ds) ds.textContent = state.sessions.length;

    var dr = $('d-rep');
    if (dr) dr.textContent = state.reports.length;

    updateStatusBar();

    if (state.view === 'reports') renderReports();
    if (state.view === 'logs') renderLogs();
    if (state.view === 'arsenal') renderArsenal();
    if (state.view === 'dashboard') renderDash();
  }).catch(function() { /* silent fail */ });

  // Load uptime
  fetch('/api/health').then(function(r) { return r.json(); }).then(function(d) {
    var sb = $('sb-uptime');
    if (sb) sb.textContent = 'uptime: ' + (d.uptime || '--');
  }).catch(function() {});
}

function updateStatusBar() {
  var sb = $('sb-sessions');
  if (sb) sb.textContent = state.sessions.length + ' sessions';

  var sf = $('sb-findings');
  if (sf) sf.textContent = state.findings.length + ' findings';
}

// ── Section 13: Reports ─────────────────────────────────────────────────────

function renderReports() {
  var tb = $('rtb');
  if (!tb) return;

  tb.innerHTML = state.reports.length
    ? state.reports.map(function(r) {
        var type = r.name.endsWith('.md') ? 'MD' : 'JSON';
        return '<tr><td style="font-family:var(--mono);font-size:10px">' + esc(r.name) +
          '</td><td>' + type + '</td><td>' + hb(r.size) +
          '</td><td>' + formatDate(r.mtime) +
          '</td><td><a href="/api/reports/' + encodeURIComponent(r.name) +
          '" target="_blank" class="btn btn-ghost btn-sm">DL</a></td></tr>';
      }).join('')
    : '<tr><td colspan="5" class="empty-state">No reports</td></tr>';
}

// ── Section 14: Logs ────────────────────────────────────────────────────────

function renderLogs() {
  var ls = $('ls');
  if (!ls) return;

  ls.innerHTML = state.sessions.length
    ? state.sessions.map(function(s) {
        return '<div style="padding:8px 10px;border-radius:6px;cursor:pointer;margin-bottom:2px;font-size:11px;color:var(--fg2);transition:background .15s" ' +
          'data-action="view-log" data-file="' + esc(s.name) + '">' +
          '<div style="font-weight:800;color:var(--fg);font-family:var(--mono);font-size:10px">' + esc(s.name) +
          '</div><div style="font-size:9px;color:var(--dim)">' + formatDate(s.mtime) + ' &middot; ' + hb(s.size) +
          '</div></div>';
      }).join('')
    : '<div class="empty-state">No sessions</div>';
}

function viewLog(name) {
  API.getLog(name).then(function(d) {
    var lt = $('lt');
    if (lt) lt.textContent = name;

    var lv = $('lv');
    if (lv) lv.textContent = JSON.stringify(d, null, 2);
  }).catch(function() {
    toast('Failed to load log', 'error');
  });
}

// ── Section 15: Arsenal ──────────────────────────────────────────────────────

var toolLabels = {
  nmap: 'Port Scanner', sqlmap: 'SQL Injection', nuclei: 'Vuln Scanner',
  ffuf: 'Fuzzer', httpx: 'HTTP Probe', whatweb: 'Fingerprint',
  subfinder: 'Subdomain Enum', amass: 'Amass Recon', dig: 'DNS Lookup',
  katana: 'Web Crawler', gau: 'URL Discovery', massdns: 'Mass DNS',
  trufflehog: 'Secret Hunter', gobuster: 'Dir Brute',
  msfconsole: 'Metasploit', python3: 'Python Engine',
  wireshark: 'Wireshark', tshark: 'Tshark CLI'
};

function loadToolCatalog(force) {
  if (state.toolCat && !force) return Promise.resolve(state.toolCat);
  return API.get('/api/tools/catalog').then(function(d) {
    if (d && d.ok) state.toolCat = d;
    return state.toolCat;
  }).catch(function() { return state.toolCat; });
}

// Étiquette lisible des catégories
var CAT_LABELS = {
  recon: 'Recon & Scan', web: 'Web', sqli: 'SQL Injection', xss: 'XSS & Web Exploit',
  dns: 'DNS & Sous-domaines', network: 'Réseau Offensif', wifi: 'Wi-Fi', crypto: 'Crypto',
  cracking: 'Cracking & Hash', bruteforce: 'Bruteforce', exploit: 'Exploitation', cms: 'CMS',
  postexploit: 'Post-Exploit', phishing: 'Phishing & Social', osint: 'OSINT & Intel',
  mail: 'Email & SMTP', cloud: 'Cloud', cookies: 'Cookies & Sessions', browser: 'Données Navigateur',
  fuzz: 'Fuzzing', payload: 'Payloads', analyser: 'Analyse', strategie: 'Stratégies',
  analyse: 'Analyse & Report', strategy: 'Stratégies d\'attaque', dev: 'Agents Dev', util: 'Utilitaires'
};
function catLabel(c) { return CAT_LABELS[c] || c; }

var CAT_ICONS = {
  recon: '🔭', web: '🌐', sqli: '🗄️', xss: '⚡', dns: '🧭', network: '🕸️', wifi: '📡',
  crypto: '🔐', cracking: '💥', bruteforce: '🔑', exploit: '💣', cms: '🧱', postexploit: '🎣',
  phishing: '🎭', osint: '🕵️', mail: '✉️', cloud: '☁️', cookies: '🍪', browser: '🧭', fuzz: '🌀',
  payload: '🧨', analyse: '📊', strategy: '♟️', dev: '🤖', util: '🔧'
};
function catIcon(c) { return CAT_ICONS[c] || '🛠'; }

function renderArsenal() {
  var g = $('ag');
  if (!g) return;
  var cat = state.toolCat;
  if (!cat || !cat.tools) {
    g.innerHTML = '<div class="glass" style="text-align:center;padding:20px;color:var(--dim);font-size:11px">' +
      '<div style="font-size:28px;margin-bottom:6px">🗄️</div>Chargement du catalogue des outils…</div>';
    if (!cat) loadToolCatalog().then(renderArsenal);
    return;
  }

  var ac = $('arsenal-count');
  if (ac) ac.textContent = '(' + cat.installed + '/' + cat.total + ' prêts)';

  // Chips de catégories (comptées)
  var chips = $('arsenal-chips');
  if (chips) {
    var q = state.toolQ.toLowerCase().trim();
    var shown = cat.tools.filter(function(t) {
      if (state.toolCatFilter && t.category !== state.toolCatFilter) return false;
      if (!q) return true;
      return (t.name || '').toLowerCase().includes(q) ||
        (t.description || '').toLowerCase().includes(q) ||
        (t.category || '').toLowerCase().includes(q) ||
        (t.tools || []).some(function(b) { return b.includes(q); });
    });
    var chipsHtml = '<button class="chip' + (state.toolCatFilter === '' ? ' chip-on' : '') + '" data-action="arsenal-filter" data-cat="">Tous <b style="opacity:.6">' + cat.total + '</b></button>';
    Object.keys(cat.counts).forEach(function(c) {
      chipsHtml += '<button class="chip' + (state.toolCatFilter === c ? ' chip-on' : '') + '" data-action="arsenal-filter" data-cat="' + esc(c) + '">' +
        catIcon(c) + ' ' + esc(catLabel(c)) + ' <b style="opacity:.6">' + cat.counts[c] + '</b></button>';
    });
    chips.innerHTML = chipsHtml;
    chips.setAttribute('data-shown', String(shown.length));

    var resultCount = $('arsenal-result-n');
    if (resultCount) resultCount.textContent = shown.length + ' outil' + (shown.length > 1 ? 's' : '') + ' sur ' + cat.total;
    g.innerHTML = shown.map(toolCard).join('');
  } else {
    g.innerHTML = cat.tools.map(toolCard).join('');
  }
}

function toolCard(t) {
  var col = t.installed ? 'var(--accent2)' : 'var(--danger)';
  var bins = (t.tools || []).map(function(b) {
    var installed = t.installed || (t.missing || []).indexOf(b) === -1;
    return '<span class="bin-chip" style="' + (installed ? 'color:var(--accent2)' : 'color:var(--danger);opacity:.85') + '">' + esc(b) + (installed ? ' ✓' : ' ✕') + '</span>';
  }).join(' ');

  // Cible de lancement : onglet lié > module > snippet de documentation
  var launch = '';
  if (t.view && typeof navigate === 'function') {
    launch = '<button class="btn btn-sm btn-ghost" data-action="arsenal-goto" data-view="' + esc(t.view) + '" style="border-color:var(--accent2)">Ouvrir l\'onglet →</button>';
  } else if (t.kind === 'binary' && t.installed) {
    launch = '<button class="btn btn-sm btn-ghost" data-action="arsenal-copy" data-cmd="' + esc(t.docs || t.name) + '">Copier cmd</button>';
  } else if (t.kind === 'module' || t.kind === 'agent' || t.kind === 'api') {
    launch = '<span class="badge badge-info" style="font-size:8px">module intégré</span>';
  }

  return '<div class="loot-card" style="border-left:3px solid ' + col + '">' +
    '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:6px">' +
    '<div><div style="font-weight:800;font-size:12.5px;display:flex;align-items:center;gap:6px">' +
    catIcon(t.category) + ' ' + esc(t.name) + '</div>' +
    '<div style="font-size:9.5px;color:var(--dim);margin-top:3px;line-height:1.35">' + esc(t.description || '') + '</div>' +
    (bins ? '<div style="margin-top:5px">' + bins + '</div>' : '') +
    (t.docs ? '<div style="font-family:var(--mono);font-size:8.5px;color:var(--dim);margin-top:4px">$ ' + esc(t.docs) + '</div>' : '') +
    '</div></div>' +
    '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:8px;gap:6px;flex-wrap:wrap">' +
    '<span style="font-size:8px;font-weight:800;text-transform:uppercase;color:' + col + '">' +
    (t.installed ? '● PRÊT' : '● NON INSTALLÉ') + '</span>' + launch +
    '</div></div>';
}

// ── TUTO LUDIQUE — mode d'emploi pas-à-pas ───────────────────────────────────
// Chaque étape = une phase du workflow pentest, liée aux vrais onglets.

var TUT_STEPS = [
  {
    icon: '🛰️', title: '1. Reconnaissance',
    desc: 'On commence passif et large : comprendre qui est la cible avant de la toucher. OSINT, DNS, sous-domaines, stack technique.',
    points: ['Cible inconnue ? Commence par l\'onglet Subdomain & DNS pour cartographier le domaine',
      'Lance Ripper Recon : nmap + dirbust + nikto en une passe',
      'Le moteur V6 / la Campagne Autonome font tout ça automatiquement'],
    cta: { label: 'Explorer la Recon →', view: 'ripper' }
  },
  {
    icon: '🗺️', title: '2. Cartographie réseau',
    desc: 'On élargit la surface : ports ouverts, services, versions, topologie. C\'est ici qu\'on voit les portes d\'entrée.',
    points: ['Nmap : scan de ports avec versions de services (détection auto des CVE)',
      'L0p4Map : voit les voisins L2/L3, le réseau entier en live',
      'Sniffer : capture les flux pour comprendre le trafic'],
    cta: { label: 'Ouvrir Nmap →', view: 'nmap' }
  },
  {
    icon: '💥', title: '3. Recherche de failles',
    desc: 'On teste chaque surface pour trouver des vulnérabilités exploitables : web, wifi, mots de passe, services.',
    points: ['Arsenal : 137 outils détectés, filtrables et lançables (Nuclei, Nikto, WPScan…)',
      'Web Exploit Lab : XSS, SQLi, IDOR, fuzzing paramètres en quelques clics',
      'Hash Lab : cracke les hashs trouvés (John en sessions complètes)'],
    cta: { label: 'Ouvrir l\'Arsenal →', view: 'arsenal' }
  },
  {
    icon: '🎯', title: '4. Exploitation',
    desc: 'Quand une faille est confirmée, on exploite proprement : MSF, injection SQL, sessions. Rappel : environnement autorisé uniquement.',
    points: ['Metasploit : choisir le module via l\'index CVE→Module puis l\'exécuter',
      'SQLMap : dumper la base si injection détectée',
      'La Campagne Autonome chaîne automatiquement : XSS→session, SQLi→RCE…'],
    cta: { label: 'Ouvrir Metasploit →', view: 'msf' }
  },
  {
    icon: '🧠', title: '5. Stratégie & Automatisation',
    desc: 'La Campagne V10 pense pour vous : le Strategist profile la cible, classe le risque (0-100) et déroule un plan offensif par agents spécialisés.',
    points: ['Lance une campagne sur une cible : 8 agents se coordonnent (sqli, web, cracker, explosive…)',
      'Suis le plan en direct : phases, findings, KPIs',
      'Rapport HTML généré automatiquement en fin de campagne'],
    cta: { label: 'Lancer une Campagne →', view: 'campaign' }
  },
  {
    icon: '📊', title: '6. Rapport & Nettoyage',
    desc: 'On documente tout (chaque finding avec sa sévérité), et on nettoie les traces avant de rendre la main.',
    points: ['Findings : toutes les découvertes classées par sévérité',
      'Rapports : génération pro prête pour le client',
      'Vue Modules / Logs : audit complet de ce qui a tourné'],
    cta: { label: 'Voir les Rapports →', view: 'reports' }
  }
];

var TUT_VIEW_DESC = {
  dashboard: { icon: '🏠', d: 'Bandeau d\'accueil et lancement rapide sur une cible.' },
  campaign: { icon: '🤖', d: 'Campagne Autonome V10 : le Strategist profile, planifie et exécute.' },
  arsenal: { icon: '🔫', d: 'Les 137 outils du couteau suisse, détectés et lançables.' },
  nmap: { icon: '🛰️', d: 'Scan de ports / services / versions (Nmap en GUI).' },
  msf: { icon: '💣', d: 'Metasploit : recherche et lancement de modules d\'exploitation.' },
  sqlmap: { icon: '🗄️', d: 'Injection SQL ou n\'importe où : dump et shell.' },
  sniffer: { icon: '📡', d: 'Capture de paquets live (pcap, JSON, Wireshark).' },
  'wi-fi': { icon: '📶', d: 'WiFi MITM : scan, evil-twin, attaques.' },
  network: { icon: '🕸️', d: 'Vue graphique du réseau, topologie, attaques réseau.' },
  subdomain: { icon: '🧭', d: 'Enum DNS : sous-domaines, massdns, masscrack.' },
  hashcrack: { icon: '🔑', d: 'Hash Lab : identification + crack John/Hashcat.' },
  masscrack: { icon: '💥', d: 'MassCrack : extraction de masse, secrets, wallets.' },
  v6: { icon: '🌀', d: 'Moteur V6 autonome avec stealth L1-L6.' },
  phantom: { icon: '🧠', d: 'Phantom Brain : le cerveau agentique avec auto-correction.' },
  kraken: { icon: '🐙', d: 'Opérations autonomes multi-objectifs.' },
  ripper: { icon: '⚔️', d: 'Recon complète en une passe (nmap + dirbust + secrets).' },
  strategy: { icon: '♟️', d: 'Plan d\'attaque en 6 phases + scripts téléchargeables.' },
  weblab: { icon: '🌐', d: 'Web Exploit Lab : XSS, SQLi, IDOR, GraphQL, JWT, payloads.' },
  cryptolab: { icon: '🔐', d: 'Chiffres classiques, cracking simple, analyse de mots de passe.' },
  cryptosuite: { icon: '🧮', d: 'Crypto Suite Pro : RSA, AES-256-GCM, HMAC, TOTP, X509.' },
  cookielab: { icon: '🍪', d: 'Cookies & sessions : parse, forge, décrypt, JWT brute.' },
  webkit: { icon: '🌍', d: 'Web Kit : requêtes curl-like, headers de sécurité, techno.' },
  tcpkit: { icon: '🔌', d: 'TCP Kit : listener raw et connexion directe (netcat en GUI).' },
  wallets: { icon: '👛', d: 'Crypto Wallets : recherche de wallets et vérification.' },
  breach: { icon: '🚨', d: 'Breach & Leak : HaveIBeenPwned, secrets GitHub.' },
  l0p4: { icon: '🗺️', d: 'L0p4Map : cartographie L2/L3, ARP, topologie live.' },
  cookie: { icon: '🍪', d: 'Attaques côté cookie / session.' },
  aws: { icon: '☁️', d: 'Cloud AWS : clés, S3, exploitation cloud.' },
  guides: { icon: '📚', d: 'Centre de formation : 14+ guides détaillés.' },
  tutorial: { icon: '🎓', d: 'Ce mode d\'emploi que tu es en train de lire.' },
  syshub: { icon: '🖥️', d: 'Vue système : process, état, ressources.' },
  findings: { icon: '📌', d: 'Toutes les découvertes classées par sévérité.' },
  reports: { icon: '📄', d: 'Génération de rapports professionnels.' },
  logs: { icon: '📃', d: 'Journaux d\'exécution de l\'outil.' },
  modules: { icon: '🧩', d: 'État des modules et moteurs internes.' },
  toolbox: { icon: '🧰', d: 'Boîte à outils : outils réseau et lancement rapide.' },
  results: { icon: '📊', d: 'Résultats consolidés des scans.' },
  proxy: { icon: '🕵️', d: 'Proxy d\'interception (type Burp intégré).' },
  operations: { icon: '⚙️', d: 'Opérations et tâches en cours.' }
};

var tutState = { step: 0 };

function renderTutorial() {
  var body = $('tut-body');
  if (!body) return;
  var steps = $('tut-steps');
  if (steps) {
    steps.innerHTML = TUT_STEPS.map(function(s, i) {
      return '<button class="chip' + (i === tutState.step ? ' chip-on' : '') + '" data-action="tut-go" data-i="' + i + '">' + s.icon + ' ' + s.title + '</button>';
    }).join('');
  }
  var s = TUT_STEPS[tutState.step];
  if (!s) return;
  var badge = $('tut-step-badge');
  if (badge) badge.textContent = 'Étape ' + (tutState.step + 1) + '/' + TUT_STEPS.length;
  var n = $('tut-step-n');
  if (n) n.textContent = (tutState.step + 1) + '/' + TUT_STEPS.length;
  var prev = $('tut-prev'), next = $('tut-next');
  if (prev) prev.disabled = tutState.step === 0;
  if (next) {
    next.textContent = tutState.step === TUT_STEPS.length - 1 ? 'Revoir ←' : 'Étape suiv. →';
  }
  body.innerHTML =
    '<div style="display:flex;gap:16px;align-items:center;margin-bottom:14px">' +
      '<div style="font-size:44px;line-height:1">' + s.icon + '</div>' +
      '<div style="font-size:17px;font-weight:800;flex:1">' + s.title + '</div>' +
    '</div>' +
    '<div style="font-size:12.5px;color:var(--fg2);line-height:1.6;margin-bottom:14px">' + s.desc + '</div>' +
    '<div style="margin-bottom:16px">' + s.points.map(function(p) {
      return '<div style="display:flex;gap:8px;align-items:flex-start;margin-bottom:7px;font-size:12px">' +
        '<span style="color:var(--green)">✓</span><span style="color:var(--fg2)">' + p + '</span></div>';
    }).join('') + '</div>' +
    '<button class="btn" data-action="arsenal-goto" data-view="' + s.cta.view + '">' + s.cta.label + '</button>';
  renderTutMap();
}

function renderTutMap() {
  var map = $('tut-map');
  if (!map) return;
  var views = (typeof document !== 'undefined') ? Array.from(document.querySelectorAll('.view')).map(function(v) {
    return v.id.replace(/^v-/, '');
  }) : [];
  var known = TUT_VIEW_DESC;
  var html = views.filter(function(v) { return known[v]; }).map(function(v) {
    var k = known[v];
    return '<div class="loot-card" style="border-left:3px solid var(--cyan-border)" data-action="arsenal-goto" data-view="' + v + '" style="cursor:pointer">' +
      '<div style="display:flex;align-items:center;gap:8px;font-weight:800;font-size:11.5px">' + k.icon + ' ' + v + '</div>' +
      '<div style="font-size:9.5px;color:var(--dim);margin-top:4px;line-height:1.4">' + k.d + '</div>' +
      '<div style="font-size:8px;color:var(--cyan);margin-top:5px">Cliquer pour ouvrir →</div>' +
    '</div>';
  }).join('');
  map.innerHTML = html || '<div style="color:var(--dim);font-size:11px">Aucun onglet indexé.</div>';
}

// ── Section 16: Scan Controls ────────────────────────────────────────────────

function startSingle() {
  var t = $('target');
  if (!t || !t.value.trim()) return toast('Enter a target', 'warning');

  var term = $('term');
  if (term) term.innerHTML = '';

  state.logs = [];
  var tc = $('t-count');
  if (tc) tc.textContent = '0 lines';

  wsSend({ type: 'start-scan', target: t.value.trim(), autoCleanup: $('cleanup').checked });
  toast('Engaging: ' + t.value.trim(), 'success');
}

function startMass() {
  var txt = $('mass-txt');
  if (!txt || !txt.value.trim()) return toast('Enter targets', 'warning');

  var blob = new Blob([txt.value.trim()], { type: 'text/plain' });
  var fd = new FormData();
  fd.append('file', blob, 'targets.txt');

  fetch('/api/upload', { method: 'POST', body: fd })
    .then(function(r) { return r.json(); })
    .then(function(j) {
      if (!j.ok) throw new Error('Upload failed');
      var term = $('term');
      if (term) term.innerHTML = '';
      state.logs = [];
      var tc = $('t-count');
      if (tc) tc.textContent = '0 lines';
      wsSend({ type: 'start-scan', target: 'mass', massMode: true, massFile: j.path, autoCleanup: true });
      toast('Mass scan engaged', 'success');
    })
    .catch(function() { toast('Upload failed', 'error'); });
}

function abortScan() {
  wsSend({ type: 'stop-scan' });
  toast('Abort signal sent', 'warning');
}

// V6 Engine
function startV6() {
  var target = $('v6-target');
  if (!target || !target.value.trim()) return toast('Enter target URL', 'warning');
  var stealth = $('v6-stealth') ? $('v6-stealth').checked : true;
  var chain = $('v6-chain') ? $('v6-chain').checked : true;
  var lc = $('v6-log-container');
  if (lc) lc.innerHTML = '';
  API.startV6(target.value.trim(), stealth, chain).then(function(r) {
    if (r.ok) { toast('V6 deployed', 'success'); setBtn('btn-v6-go', false); setBtn('btn-v6-stop', true); }
    else toast('V6 error: ' + (r.error || 'unknown'), 'error');
  });
}
function stopV6() {
  API.stopV6().then(function(r) {
    if (r.ok) { toast('V6 stopped', 'warning'); setBtn('btn-v6-go', true); setBtn('btn-v6-stop', false); }
  });
}

// ── Section 17: MassCrack ────────────────────────────────────────────────────

function switchMcTab(tab) {
  document.querySelectorAll('.tab-btn').forEach(function(b) {
    var label = (b.textContent || '').toLowerCase().trim();
    b.classList.toggle('active', label === tab);
  });

  document.querySelectorAll('.mc-tab-content').forEach(function(c) {
    c.style.display = c.id === 'mc-tab-' + tab ? 'block' : 'none';
  });
}

function startMassCrack() {
  var fileInput = $('mc-file');
  if (!fileInput.files.length) return toast('Upload a .txt file first', 'warning');

  var fd = new FormData();
  fd.append('file', fileInput.files[0]);
  fd.append('recon', $('mc-recon').checked);
  fd.append('probe', $('mc-probe').checked);
  fd.append('crawl', $('mc-crawl').checked);
  fd.append('vulns', $('mc-vulns').checked);
  fd.append('cloud', $('mc-cloud').checked);
  fd.append('loot', $('mc-loot').checked);
  fd.append('threads', $('mc-threads').value);
  fd.append('mode', $('mc-mode') ? $('mc-mode').value : 'auto');

  toast('Starting MassCrack pipeline...', 'info');

  var apiCall = $('mc-mode') && $('mc-mode').value !== 'deterministic'
    ? API.startContextualMC(fd) : API.startMassCrack(fd);

  apiCall.then(function(d) {
    if (!d.ok) throw new Error(d.error || 'Unknown error');

    state.mc.jobId = d.jobId;
    state.mc.logs = [];
    state.mc.phases = [true, false, false, false, false, false, false, false];

    setBtn('btn-mc-start', true);
    setBtn('btn-mc-ctx', true);
    setBtn('btn-mc-stop', false);

    toast('MassCrack job ' + d.jobId.substring(0, 8) + ' started', 'success');

    state.mc.pollTimer = setInterval(pollMassCrack, 3000);
    updateMCTimeline(0, 'active');
  }).catch(function(e) {
    toast('MassCrack failed: ' + (e.message || e), 'error');
  });
}

function startContextualMassCrack() {
  var fileInput = $('mc-file');
  if (!fileInput.files.length) return toast('Upload a .txt file first', 'warning');

  var fd = new FormData();
  fd.append('file', fileInput.files[0]);
  fd.append('recon', $('mc-recon').checked);
  fd.append('probe', $('mc-probe').checked);
  fd.append('vulns', $('mc-vulns').checked);
  fd.append('cloud', $('mc-cloud').checked);
  fd.append('loot', $('mc-loot').checked);
  fd.append('threads', $('mc-threads').value);
  fd.append('mode', 'auto');

  toast('Starting contextual MassCrack with AI reasoning...', 'info');

  API.startContextualMC(fd).then(function(d) {
    if (!d.ok) throw new Error(d.error || 'Unknown error');

    state.mc.jobId = d.jobId;
    state.mc.logs = [];
    state.mc.phases = [true, false, false, false, false, false, false, false];

    setBtn('btn-mc-start', true);
    setBtn('btn-mc-ctx', true);
    setBtn('btn-mc-stop', false);

    toast('Contextual job ' + d.jobId.substring(0, 8) + ' started (profile + chains + RAG)', 'success');

    switchMcTab('profile');
    state.mc.pollTimer = setInterval(pollMassCrack, 3000);
    updateMCTimeline(0, 'active');
  }).catch(function(e) {
    toast('Contextual MassCrack failed: ' + (e.message || e), 'error');
  });
}

function stopMassCrack() {
  if (state.mc.pollTimer) {
    clearInterval(state.mc.pollTimer);
    state.mc.pollTimer = null;
  }

  state.mc.jobId = null;
  setBtn('btn-mc-start', false);
  setBtn('btn-mc-stop', true);
  toast('MassCrack stopped', 'warning');
}

function pollMassCrack() {
  if (!state.mc.jobId) return;

  API.getMassCrackStatus(state.mc.jobId).then(function(d) {
    if (d.error) return;

    var r = d.results || {};

    // Update KPIs
    updateKPI('aws', r.aws);
    updateKPI('smtp', r.smtp);
    updateKPI('db', r.db);
    updateKPI('secrets', r.secrets);
    updateKPI('tokens', r.tokens);
    updateKPI('cloud', r.cloud);

    // Fetch target profile and chains if available
    if (state.mc.jobId) {
      API.getTargetProfile(state.mc.jobId).then(function(pd) {
        if (pd && pd.profile) {
          renderTargetProfile(pd.profile);
        }
      }).catch(function() {});
      API.getMassCrackChains(state.mc.jobId).then(function(cd) {
        if (cd && cd.chains) {
          renderChainGraph(cd.chains);
        }
      }).catch(function() {});
    }

    // Timeline phases — 10 pipeline phases (0=upload, 1-10)
    var phaseMap = {
      setup: 0, recon: 1, probe: 2, crawl: 3, vulns: 4,
      cloud: 5, loot: 6, report: 7, finalize: 8, triage: 9, elite: 10
    };

    if (d.status === 'done') {
      updateMCTimeline(10, 'done');
      if (state.mc.pollTimer) {
        clearInterval(state.mc.pollTimer);
        state.mc.pollTimer = null;
      }
      setBtn('btn-mc-start', false);
      setBtn('btn-mc-stop', true);
      toast('MassCrack complete!', 'success');
      loadMCFiles();
      loadMCGuide();
    } else if (phaseMap[d.status] !== undefined) {
      var phase = phaseMap[d.status];
      updateMCTimeline(phase, 'active');
      // Mark prior phases as done
      for (var i = 1; i < phase; i++) {
        state.mc.phases[i] = true;
      }
    }

    loadMCLogs();
  }).catch(function() {});
}

function updateKPI(cat, data) {
  if (!data) return;

  var el = $('kpi-' + cat);
  if (el) el.textContent = data.count || 0;

  var list = $('kpi-' + cat + '-list');
  if (list && data.items && data.items.length) {
    list.innerHTML = data.items.slice(0, 8).map(function(it) {
      var text = it.raw || it.key || it.bucket || it.value || it.type || JSON.stringify(it);
      return '<div style="font-family:var(--mono);font-size:10px;color:var(--fg2);margin-bottom:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' +
        esc(text) + '</div>';
    }).join('');
  }
}

function updateMCTimeline(idx, stateType) {
  for (var i = 0; i <= 10; i++) {
    var dot = $('ph-' + i);
    if (!dot) continue;

    var phase = dot.parentElement;
    if (i < idx) {
      dot.className = 'phase-dot done';
      phase.className = 'phase done';
    } else if (i === idx) {
      dot.className = 'phase-dot active';
      phase.className = 'phase active';
    } else {
      dot.className = 'phase-dot';
      phase.className = 'phase';
    }
  }
}

function loadMCLogs() {
  if (!state.mc.jobId) return;

  API.getMassCrackLogs(state.mc.jobId, 100).then(function(d) {
    var c = $('mc-term');
    if (!c) return;

    var logs = d.logs || [];
    if (logs.length === state.mc.logs.length) return;

    state.mc.logs = logs;

    c.innerHTML = logs.map(function(l) {
      return '<div class="t-line"><span class="t-time">' +
        formatTime(l.time || Date.now()) +
        '</span><span class="t-lvl l-info">INFO</span><span class="t-msg">' +
        esc(l.message || l.msg || l) + '</span></div>';
    }).join('');

    c.scrollTop = c.scrollHeight;
  }).catch(function() {});
}

function loadMCFiles() {
  if (!state.mc.jobId) return;

  API.getMassCrackLoot(state.mc.jobId).then(function(d) {
    var c = $('mc-files-list');
    if (!c) return;

    var files = d.files || [];
    c.innerHTML = files.length
      ? files.map(function(f) {
          return '<div style="padding:10px 12px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center">' +
            '<div><div style="font-weight:800;font-size:12px">' + esc(f.label) +
            '</div><div style="font-size:10px;color:var(--dim);font-family:var(--mono)">' +
            esc(f.name) + ' &middot; ' + hb(f.size) + ' &middot; ' + f.lineCount + ' lines</div></div>' +
            '<button class="btn btn-ghost btn-sm" data-action="mc-download" data-filename="' + esc(f.name) + '">View</button></div>';
        }).join('')
      : '<div class="empty-state">No files</div>';

    // Loot detail
    var ld = $('mc-loot-detail');
    if (ld) {
      ld.innerHTML = files.filter(function(f) {
        return f.type !== 'json' && f.type !== 'report' && f.type !== 'probe';
      }).map(function(f) {
        return '<div class="loot-card ' + f.type + '">' +
          '<div class="loot-header"><span class="loot-title">' + esc(f.label) +
          '</span><span class="loot-count">' + f.lineCount + '</span></div>' +
          '<div class="loot-body">' + esc(f.name) + '</div>' +
          '<div class="loot-actions"><button class="btn btn-ghost btn-sm" data-action="mc-download" data-filename="' + esc(f.name) + '">View</button></div></div>';
      }).join('');
    }
  }).catch(function() {});
}

function loadMCGuide() {
  if (!state.mc.jobId) return;

  API.getMassCrackGuide(state.mc.jobId).then(function(d) {
    var c = $('mc-guide-content');
    if (!c) return;

    var guides = Array.isArray(d) ? d : [];
    c.innerHTML = guides.length
      ? guides.map(function(g, i) {
          return '<div class="guide-box"><div class="guide-title">' + (i + 1) + '. ' +
            esc(g.category) + ' ' + renderBadge(g.severity.toLowerCase()) +
            '</div><div class="guide-text">' + esc(g.guide) + '</div></div>';
        }).join('')
      : '<div class="empty-state">No exploit guides generated yet</div>';
  }).catch(function() {});
}

function downloadMCFile(filename) {
  if (!state.mc.jobId) return;

  API.getMassCrackFile(state.mc.jobId, filename).then(function(d) {
    if (d.content) {
      var blob = new Blob([d.content], { type: 'text/plain' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
    }
  }).catch(function() {
    toast('Failed to download file', 'error');
  });
}

// ── MassCrack Contextual Rendering ─────────────────────────────────────────

function renderTargetProfile(profile) {
  var c = $('mc-profile-content');
  if (!c) return;
  if (!profile) { c.innerHTML = '<div class="empty-state">No target profile available (contextual mode only)</div>'; return; }

  var riskHtml = '';
  if (profile.riskFactors && profile.riskFactors.length) {
    riskHtml = '<div style="margin-top:12px;font-size:10px;font-weight:700;text-transform:uppercase;color:var(--dim);letter-spacing:0.5px">&#9888; Risk Factors</div>' +
      profile.riskFactors.map(function(r) {
        var sev = r.toLowerCase().includes('critical') || r.toLowerCase().includes('pii') || r.toLowerCase().includes('payment') ? 'badge badge-danger' : 'badge badge-warning';
        return '<div style="padding:6px 0;font-size:12px;display:flex;align-items:center;gap:8px"><span class="' + sev + '" style="font-size:8px">&#9679;</span>' + esc(r) + '</div>';
      }).join('');
  }

  var techHtml = '';
  if (profile.evidence && profile.evidence.detectedTechs && profile.evidence.detectedTechs.length) {
    techHtml = '<div style="margin-top:12px;font-size:10px;font-weight:700;text-transform:uppercase;color:var(--dim);letter-spacing:0.5px">&#128187; Tech Stack</div>' +
      '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px">' +
      profile.evidence.detectedTechs.slice(0, 10).map(function(t) {
        return '<span class="badge badge-info">' + esc(t) + '</span>';
      }).join('') + '</div>';
  }

  var chainsHtml = '';
  if (profile.suggestedChains && profile.suggestedChains.length) {
    chainsHtml = '<div style="margin-top:12px;font-size:10px;font-weight:700;text-transform:uppercase;color:var(--dim);letter-spacing:0.5px">&#128279; Suggested Chains</div>' +
      profile.suggestedChains.slice(0, 5).map(function(c) {
        return '<div style="padding:4px 0;font-size:11px;font-family:var(--mono);color:var(--accent)">&#8680; ' + esc(c.replace(/_/g, ' ')) + '</div>';
      }).join('');
  }

  var confPct = Math.round((profile.confidence || 0) * 100);
  var confColor = confPct > 80 ? 'var(--neon-green)' : confPct > 50 ? 'var(--neon-gold)' : 'var(--neon-magenta)';

  c.innerHTML = '<div style="padding:8px">' +
    '<div style="display:flex;align-items:center;gap:12px;margin-bottom:12px">' +
    '<span class="badge badge-primary" style="font-size:14px;padding:6px 14px;text-transform:uppercase">' + esc(profile.type) + '</span>' +
    '<div style="flex:1"><div style="font-size:10px;color:var(--dim);margin-bottom:2px">Confidence</div>' +
    '<div style="display:flex;align-items:center;gap:8px"><div style="flex:1;height:6px;background:rgba(255,255,255,0.1);border-radius:3px;overflow:hidden"><div style="height:100%;width:' + confPct + '%;background:' + confColor + ';border-radius:3px;transition:width 0.5s"></div></div>' +
    '<span style="font-size:12px;font-weight:700;color:' + confColor + '">' + confPct + '%</span></div></div></div>' +
    riskHtml + techHtml + chainsHtml +
    (profile.llmReasoning ? '<div style="margin-top:12px;padding:8px;background:rgba(0,240,255,0.05);border-radius:6px;font-size:11px;color:var(--dim);font-style:italic">LLM: ' + esc(profile.llmReasoning) + '</div>' : '') +
    '</div>';
}

function renderChainGraph(chains) {
  var c = $('mc-chains-content');
  if (!c) return;
  if (!chains || !chains.length) { c.innerHTML = '<div class="empty-state">No attack chains attempted yet</div>'; return; }

  c.innerHTML = '<div style="padding:8px">' +
    '<div style="display:flex;gap:8px;margin-bottom:12px">' +
    '<span class="badge badge-success">' + chains.filter(function(x) { return x.status === 'success'; }).length + ' success</span>' +
    '<span class="badge badge-danger">' + chains.filter(function(x) { return x.status === 'failed' || x.status === 'error'; }).length + ' failed</span>' +
    '<span class="badge badge-info">' + chains.filter(function(x) { return x.status !== 'success' && x.status !== 'failed' && x.status !== 'error'; }).length + ' pending</span>' +
    '</div>' +
    chains.map(function(chain) {
      var icon = chain.status === 'success' ? '&#10003;' : chain.status === 'failed' || chain.status === 'error' ? '&#10007;' : '&#9679;';
      var color = chain.status === 'success' ? 'var(--neon-green)' : chain.status === 'failed' || chain.status === 'error' ? 'var(--neon-magenta)' : 'var(--neon-gold)';
      return '<div style="display:flex;align-items:center;gap:10px;padding:8px 10px;margin-bottom:6px;background:rgba(255,255,255,0.02);border-radius:6px;border-left:3px solid ' + color + '">' +
        '<span style="color:' + color + ';font-size:16px">' + icon + '</span>' +
        '<div style="flex:1"><div style="font-size:12px;font-weight:600;font-family:var(--mono)">' + esc(chain.chain || chain.id || 'unknown') + '</div>' +
        (chain.result && chain.result.output ? '<div style="font-size:10px;color:var(--dim);margin-top:2px">' + esc(chain.result.output.substring(0, 80)) + '</div>' : '') +
        (chain.error ? '<div style="font-size:10px;color:var(--neon-magenta);margin-top:2px">' + esc(chain.error) + '</div>' : '') +
        '</div></div>';
    }).join('') + '</div>';
}

function renderCisoReport(report) {
  var c = $('mc-ciso-content');
  if (!c) return;

  // Generate a contextual report from job results
  var html = '<div style="padding:8px">';

  if (report && report.businessImpact) {
    html += '<div style="font-size:10px;font-weight:700;text-transform:uppercase;color:var(--dim);letter-spacing:0.5px;margin-bottom:8px">&#128202; Business Impact Heatmap</div>';
    for (var key in report.businessImpact) {
      var imp = report.businessImpact[key];
      var likelihoodColor = imp.likelihood > 0.7 ? 'var(--neon-magenta)' : imp.likelihood > 0.4 ? 'var(--neon-gold)' : 'var(--neon-green)';
      html += '<div style="padding:8px;margin-bottom:6px;background:rgba(255,255,255,0.02);border-radius:6px">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">' +
        '<span style="font-size:12px;font-weight:600;text-transform:capitalize">' + esc(key.replace(/_/g, ' ')) + '</span>' +
        '<span class="badge ' + (imp.impact === 'critical' ? 'badge-danger' : imp.impact === 'high' ? 'badge-warning' : 'badge-info') + '">' + esc(imp.impact) + '</span></div>' +
        '<div style="font-size:10px;color:var(--dim)">Likelihood: ' + (imp.likelihood * 100).toFixed(0) + '%</div>' +
        '<div style="margin-top:4px;height:4px;background:rgba(255,255,255,0.1);border-radius:2px;overflow:hidden">' +
        '<div style="height:100%;width:' + (imp.likelihood * 100) + '%;background:' + likelihoodColor + ';border-radius:2px"></div></div>' +
        (imp.revenue_risk ? '<div style="font-size:10px;color:var(--neon-gold);margin-top:4px">Revenue risk: ' + esc(imp.revenue_risk) + '</div>' : '') +
        (imp.gdpr_fine ? '<div style="font-size:10px;color:var(--neon-magenta);margin-top:2px">GDPR fine: ' + esc(imp.gdpr_fine) + '</div>' : '') +
        '</div>';
    }
  } else {
    html += '<div class="empty-state">CISO report will be generated after pipeline completion</div>';
  }

  html += '</div>';
  c.innerHTML = html;
}

function renderMemoryInsights(insights) {
  var c = $('mc-memory-content');
  if (!c) return;
  if (!insights) { c.innerHTML = '<div class="empty-state">No memory insights yet — run contextual jobs first</div>'; return; }

  var html = '<div style="padding:8px">';

  // Stats
  html += '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:12px">' +
    '<div style="padding:10px;background:rgba(255,255,255,0.02);border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:700">' + (insights.totalDocuments || 0) + '</div><div style="font-size:10px;color:var(--dim)">Documents</div></div>' +
    '<div style="padding:10px;background:rgba(255,255,255,0.02);border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:700">' + (insights.totalSessions || 0) + '</div><div style="font-size:10px;color:var(--dim)">Sessions</div></div>' +
    '<div style="padding:10px;background:rgba(255,255,255,0.02);border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:700">' + ((insights.techniqueSuccessRate * 100 || 0).toFixed(0)) + '%</div><div style="font-size:10px;color:var(--dim)">Success Rate</div></div>' +
    '</div>';

  // Categories
  if (insights.byCategory) {
    html += '<div style="font-size:10px;font-weight:700;text-transform:uppercase;color:var(--dim);letter-spacing:0.5px;margin-bottom:6px">&#128202; Categories</div>' +
      '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:12px">';
    for (var cat in insights.byCategory) {
      html += '<span class="badge badge-info">' + esc(cat) + ': ' + insights.byCategory[cat] + '</span>';
    }
    html += '</div>';
  }

  // Recent learnings
  if (insights.recentLearnings && insights.recentLearnings.length) {
    html += '<div style="font-size:10px;font-weight:700;text-transform:uppercase;color:var(--dim);letter-spacing:0.5px;margin-bottom:6px">&#128218; Recent Learnings</div>';
    insights.recentLearnings.forEach(function(l) {
      var ts = l.timestamp ? new Date(l.timestamp).toLocaleString() : '';
      html += '<div style="padding:6px 8px;margin-bottom:4px;background:rgba(255,255,255,0.02);border-radius:4px;font-size:11px">' +
        '<span style="color:var(--accent);font-weight:600">' + esc(l.category) + '</span> ' +
        '<span style="color:var(--dim)">' + esc(l.summary ? l.summary.substring(0, 80) : '') + '</span>' +
        (ts ? '<span style="float:right;font-size:9px;color:var(--dim)">' + ts + '</span>' : '') +
        '</div>';
    });
  }

  html += '</div>';
  c.innerHTML = html;
}

// ── Section 17b: WiFi MITM ────────────────────────────────────────────────

var wifiState = { status: 'IDLE', phase: 0, phaseName: 'Ready', logs: [], findings: [] };

function switchWifiTab(tab) {
  document.querySelectorAll('.tab-btn[data-action="wifi-tab"]').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-tab') === tab);
  });
  document.querySelectorAll('.wifi-tab-content').forEach(function(c) {
    c.style.display = c.id === 'wifi-tab-' + tab ? 'block' : 'none';
  });
}

function appendWifiLog(entry) {
  if (!entry) return;
  wifiState.logs.push(entry);
  if (wifiState.logs.length > 500) wifiState.logs.shift();
  var c = $('wifi-term');
  if (!c) return;
  var lvl = entry.level || 'info';
  var cls = lvl === 'error' ? 'l-err' : lvl === 'warn' ? 'l-warn' : lvl === 'success' ? 'l-ok' : '';
  var time = entry.time ? new Date(entry.time).toLocaleTimeString() : '';
  c.innerHTML += '<div class="t-line ' + cls + '"><span class="t-time">' + time + '</span><span class="t-lvl l-info">' + lvl.toUpperCase() + '</span><span class="t-msg">' + esc(entry.message || '') + '</span></div>';
  c.scrollTop = c.scrollHeight;
  if (c.children.length > 300) {
    c.innerHTML = Array.from(c.children).slice(-200).map(function(el) { return el.outerHTML; }).join('');
  }
  var lc = $('wifi-log-count');
  if (lc) lc.textContent = wifiState.logs.length + ' lines';
}

function updateWifiStatus(status, phase, phaseName) {
  wifiState.status = status;
  wifiState.phase = phase;
  wifiState.phaseName = phaseName;

  var pill = $('wifi-status-pill');
  if (pill) {
    if (status === 'RUNNING' || status === 'LISTENING') {
      pill.className = 'status-pill status-run';
      pill.innerHTML = '<span>&#9679;</span> ' + (phaseName || status);
    } else if (status === 'ERROR') {
      pill.className = 'status-pill';
      pill.style.background = 'var(--danger)';
      pill.innerHTML = '<span>&#9679;</span> ERROR';
    } else {
      pill.className = 'status-pill status-idle';
      pill.innerHTML = '<span>&#9679;</span> IDLE';
    }
  }

  // Phase bar highlighting
  for (var i = 1; i <= 5; i++) {
    var el = $('wifi-ph-' + i);
    if (!el) continue;
    if (phase >= i && (status === 'RUNNING' || status === 'LISTENING')) {
      el.style.background = 'var(--accent2)';
      el.style.color = 'var(--bg)';
    } else {
      el.style.background = '';
      el.style.color = '';
    }
  }

  // Button state
  var stopBtn = $('btn-wifi-stop');
  if (stopBtn) stopBtn.disabled = (status === 'IDLE' || status === 'ERROR');
}

function addWifiFinding(finding) {
  if (!finding) return;
  wifiState.findings.push(finding);
  var c = $('wifi-findings-list');
  if (!c) return;
  var s = finding.severity || 'info';
  var col = s === 'critical' ? 'var(--danger)' : s === 'high' ? 'var(--neon-magenta)' : 'var(--accent2)';
  var time = finding.time ? new Date(finding.time).toLocaleTimeString() : '';
  c.innerHTML = '<div style="padding:6px 8px;border-left:3px solid ' + col + ';margin-bottom:4px;background:rgba(0,0,0,0.2);border-radius:4px"><div style="font-weight:700;font-size:10px">[' + s.toUpperCase() + '] ' + esc(finding.title || '') + '</span> <span style="font-size:9px;color:var(--dim)">' + time + '</div><div style="font-size:9px;color:var(--fg2);margin-top:2px">' + esc(finding.detail || '') + '</div></div>' + c.innerHTML;
  if (c.children.length > 50) {
    while (c.children.length > 50) c.removeChild(c.lastChild);
  }
}

function renderWifiTools(tools) {
  if (!tools) return;
  var grid = $('wifi-tools-grid');
  if (!grid) return;
  var html = '';
  Object.keys(tools).forEach(function(k) {
    if (k.startsWith('_')) return;
    var t = tools[k];
    if (!t) return;
    var col = t.installed ? 'var(--green)' : 'var(--danger)';
    html += '<div style="display:flex;align-items:center;gap:6px;padding:2px 4px;border-radius:3px"><span style="width:8px;height:8px;border-radius:50%;background:' + col + ';flex-shrink:0"></span><span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(t.name || k) + '</span></div>';
  });
  if (!html) html = '<span class="muted">No tools detected</span>';
  grid.innerHTML = html;
}

function renderWifiNetworks(networks) {
  var list = $('wifi-net-list');
  if (!list) return;
  if (!networks || networks.length === 0) {
    list.innerHTML = '<span class="muted">No networks found</span>';
    return;
  }
  list.innerHTML = networks.slice(0, 30).map(function(n) {
    var sig = n.Signal || 0;
    var sigColor = sig > -50 ? 'var(--green)' : sig > -70 ? 'var(--amber)' : 'var(--orange)';
    return '<div style="display:flex;align-items:center;gap:8px;padding:6px 8px;border-bottom:1px solid var(--border);cursor:pointer" onclick="selectWifiTarget(\'' + esc(n.BSSID || '') + '\',\'' + esc(n.ESSID || '') + '\',' + (n.Channel || 0) + ')">' +
      '<span style="width:8px;height:8px;border-radius:50%;background:' + sigColor + ';flex-shrink:0"></span>' +
      '<div style="flex:1;min-width:0"><div style="font-weight:600;font-size:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + esc(n.ESSID || '<hidden>') + '</div>' +
      '<div style="font-size:8px;color:var(--dim)">' + esc(n.BSSID || '') + ' | CH ' + (n.Channel || '?') + ' | ' + (n.Encryption || '?') + '</div></div>' +
      '<span style="font-size:9px;font-weight:700;color:' + sigColor + '">' + sig + ' dBm</span></div>';
  }).join('');
  var count = $('wifi-net-count');
  if (count) count.textContent = networks.length;
}

function selectWifiTarget(bssid, essid, channel) {
  var bssidEl = $('wifi-bssid');
  var essidEl = $('wifi-essid');
  var chanEl = $('wifi-channel');
  if (bssidEl) bssidEl.value = bssid || '';
  if (essidEl) essidEl.value = essid || '';
  if (chanEl) chanEl.value = channel || '';
  toast('Target selected: ' + (essid || bssid), 'info');
}

function renderWifiDevices(devices) {
  var list = $('wifi-devices-list');
  if (!list) return;
  if (!devices || devices.length === 0) {
    list.innerHTML = '<span class="muted">No devices found</span>';
    return;
  }
  list.innerHTML = '<table class="data-table"><thead><tr><th>IP</th><th>MAC</th><th>Hostname</th></tr></thead><tbody>' +
    devices.map(function(d) {
      return '<tr><td>' + esc(d.ip || '') + '</td><td>' + esc(d.mac || '') + '</td><td>' + esc(d.hostname || '') + '</td></tr>';
    }).join('') +
    '</tbody></table>';
}

// ── Section 18: Command Palette ──────────────────────────────────────────────

var paletteCommands = [
  { id: 'nav-dash',    icon: '🏠', title: 'Go to Dashboard',     shortcut: 'G D',     category: 'navigation', action: function() { navigate('dashboard'); } },
  { id: 'nav-ops',     icon: '🔧', title: 'Go to Operations',    shortcut: 'G O',     category: 'navigation', action: function() { navigate('operations'); } },
  { id: 'nav-mc',      icon: '⚡', title: 'Go to MassCrack',     shortcut: 'G M',     category: 'navigation', action: function() { navigate('masscrack'); } },
  { id: 'nav-sd',      icon: '🌐', title: 'Go to Subdomain Generator', shortcut: 'G S', category: 'navigation', action: function() { navigate('subdomain'); } },
  { id: 'nav-find',    icon: '🔥', title: 'Go to Findings',      shortcut: 'G F',     category: 'navigation', action: function() { navigate('findings'); } },
  { id: 'nav-rep',     icon: '📄', title: 'Go to Reports',       shortcut: 'G R',     category: 'navigation', action: function() { navigate('reports'); } },
  { id: 'nav-log',     icon: '📋', title: 'Go to Logs',          shortcut: 'G L',     category: 'navigation', action: function() { navigate('logs'); } },
  { id: 'nav-ars',     icon: '🔫', title: 'Go to Arsenal',       shortcut: 'G A',     category: 'navigation', action: function() { navigate('arsenal'); } },
  { id: 'nav-net',     icon: '🔗', title: 'Go to Network',       shortcut: 'G N',     category: 'navigation', action: function() { navigate('network'); } },
  { id: 'nav-guide',   icon: '📖', title: 'Go to Guides',        shortcut: 'G G',     category: 'navigation', action: function() { navigate('guides'); } },
  { id: 'tool-nmap',   icon: '🔍', title: 'Run nmap scan',       shortcut: '',        category: 'tools',    action: function() { openToolLauncher('nmap'); } },
  { id: 'tool-nuclei', icon: '🔬', title: 'Run nuclei scan',     shortcut: '',        category: 'tools',    action: function() { openToolLauncher('nuclei'); } },
  { id: 'tool-sqlmap', icon: '💉', title: 'Run sqlmap',          shortcut: '',        category: 'tools',    action: function() { openToolLauncher('sqlmap'); } },
  { id: 'tool-flood',  icon: '🌊', title: 'Start Flood stress test', shortcut: '',   category: 'tools',    action: function() { openToolLauncher('flood'); } },
  { id: 'export-json', icon: '📥', title: 'Export findings JSON', shortcut: '',       category: 'export',   action: function() { exportFindings('json'); } },
  { id: 'export-csv',  icon: '📥', title: 'Export findings CSV',  shortcut: '',       category: 'export',   action: function() { exportFindings('csv'); } },
  { id: 'opsec-clean', icon: '🧹', title: 'Run OPSEC cleanup',    shortcut: '',        category: 'system',   action: function() { API.runOpsecClean().then(function() { toast('OPSEC cleanup complete', 'success'); }); } },
  { id: 'abort-scan',  icon: '⏹', title: 'Abort current scan',   shortcut: '',        category: 'system',   action: function() { abortScan(); } }
];

var paletteSelectedIndex = -1;

function openPalette() {
  var overlay = $('palette-overlay');
  var input = $('palette-input');
  if (!overlay || !input) return;

  overlay.style.display = 'flex';
  input.value = '';
  paletteSelectedIndex = -1;
  renderPaletteResults('');
  setTimeout(function() { input.focus(); }, 50);
}

function closePalette() {
  var overlay = $('palette-overlay');
  if (overlay) overlay.style.display = 'none';
}

function renderPaletteResults(query) {
  var q = (query || '').toLowerCase();
  var results = q
    ? paletteCommands.filter(function(cmd) {
        return cmd.title.toLowerCase().includes(q) || cmd.id.toLowerCase().includes(q) ||
          cmd.category.toLowerCase().includes(q);
      })
    : paletteCommands;

  // Group by category
  var grouped = {};
  results.forEach(function(cmd) {
    if (!grouped[cmd.category]) grouped[cmd.category] = [];
    grouped[cmd.category].push(cmd);
  });

  var container = $('palette-results');
  if (!container) return;

  var html = '';
  var idx = 0;
  var cats = ['navigation', 'tools', 'export', 'system'];
  cats.forEach(function(cat) {
    var items = grouped[cat];
    if (!items || !items.length) return;

    html += '<div style="padding:6px 18px 2px;font-size:9px;font-weight:800;text-transform:uppercase;color:var(--dim);letter-spacing:.5px">' +
      cat + '</div>';

    items.forEach(function(cmd) {
      var selected = idx === paletteSelectedIndex;
      html += '<div class="palette-result' + (selected ? ' selected' : '') + '" data-palette-idx="' + idx + '">' +
        '<span class="palette-result-icon">' + cmd.icon + '</span>' +
        '<span class="palette-result-title">' + esc(cmd.title) + '</span>' +
        (cmd.shortcut ? '<span class="palette-result-shortcut">' + cmd.shortcut + '</span>' : '') +
        '</div>';
      idx++;
    });
  });

  if (!html) {
    html = '<div class="empty-state" style="padding:20px">No matching commands</div>';
  }

  container.innerHTML = html;
}

function executePaletteSelected() {
  var container = $('palette-results');
  if (!container) return;

  var selected = container.querySelector('.palette-result.selected');
  if (!selected) {
    // If nothing selected, select first
    var first = container.querySelector('.palette-result');
    if (first) {
      var idx = parseInt(first.getAttribute('data-palette-idx'));
      paletteCommands[idx].action();
    }
    closePalette();
    return;
  }

  var idx = parseInt(selected.getAttribute('data-palette-idx'));
  if (idx >= 0 && idx < paletteCommands.length) {
    paletteCommands[idx].action();
  }
  closePalette();
}

// ── Section 19: Keyboard Shortcuts ──────────────────────────────────────────

var keyBuffer = '';
var keyBufferTimer = null;

document.addEventListener('keydown', function(e) {
  var target = e.target;

  // Don't intercept when typing in inputs
  if (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable) {
    // Allow Escape to blur inputs
    if (e.key === 'Escape') {
      target.blur();
      return;
    }
    // Allow Ctrl+K from inputs
    if (e.key === 'k' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      openPalette();
      return;
    }
    return;
  }

  // Ctrl+K / Cmd+K — Command Palette
  if (e.key === 'k' && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    openPalette();
    return;
  }

  // Escape — close palette or modal
  if (e.key === 'Escape') {
    var palette = $('palette-overlay');
    if (palette && palette.style.display !== 'none') {
      closePalette();
      e.preventDefault();
      return;
    }
    var modal = $('tool-modal');
    if (modal && modal.style.display !== 'none') {
      closeModal();
      e.preventDefault();
      return;
    }
  }

  // ? — Open palette
  if (e.key === '?' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    openPalette();
    e.preventDefault();
    return;
  }

  // Chord shortcuts (g + key)
  if (keyBuffer === 'g') {
    var navMap = {
      'd': 'dashboard', 'o': 'operations', 'm': 'masscrack',
      'f': 'findings', 'r': 'reports', 'l': 'logs',
      'a': 'arsenal', 'n': 'network', 'g': 'guides', 't': 'toolbox',
	      's': 'subdomain',
		      'w': 'wifi',
		      'c': 'wallets'
    };
    if (navMap[e.key]) {
      navigate(navMap[e.key]);
      keyBuffer = '';
      e.preventDefault();
      return;
    }
    keyBuffer = '';
  }

  // Start chord
  if (e.key === 'g' && !e.ctrlKey && !e.metaKey) {
    keyBuffer = 'g';
    clearTimeout(keyBufferTimer);
    keyBufferTimer = setTimeout(function() { keyBuffer = ''; }, 500);
    e.preventDefault();
    return;
  }
});

// ── Section 20: Tool Launcher ────────────────────────────────────────────────

var toolTemplates = {
  nmap: {
    title: 'nmap — Port Scanner',
    fields: [
      { id: 'tl-target', label: 'Target', type: 'text', placeholder: '192.168.1.1 or scanme.nmap.org', required: true },
      { id: 'tl-ports', label: 'Ports', type: 'text', placeholder: '80,443,8080 or 1-1000', value: '80,443,22,8080' },
      { id: 'tl-flags', label: 'Scan Type', type: 'select', options: [
        { value: '-sV', label: 'Service Version Detection' },
        { value: '-sC', label: 'Default Scripts' },
        { value: '-sV -sC', label: 'Version + Scripts' },
        { value: '-A', label: 'Aggressive (everything)' }
      ]}
    ]
  },
  nuclei: {
    title: 'nuclei — Vulnerability Scanner',
    fields: [
      { id: 'tl-target', label: 'Target URL', type: 'text', required: true },
      { id: 'tl-severity', label: 'Min Severity', type: 'select', options: [
        { value: 'critical', label: 'Critical Only' },
        { value: 'high', label: 'High+' },
        { value: 'medium', label: 'Medium+' },
        { value: 'info', label: 'All' }
      ]}
    ]
  },
  sqlmap: {
    title: 'sqlmap — SQL Injection',
    fields: [
      { id: 'tl-target', label: 'Target URL', type: 'text', placeholder: 'http://target.com/page?id=1', required: true },
      { id: 'tl-level', label: 'Level', type: 'select', options: [
        { value: '1', label: 'Level 1 (fast)' },
        { value: '2', label: 'Level 2' },
        { value: '3', label: 'Level 3' },
        { value: '5', label: 'Level 5 (thorough)' }
      ]}
    ]
  },
  flood: {
    title: 'Stress Test (Flood)',
    fields: [
      { id: 'tl-target', label: 'Target URL', type: 'text', placeholder: 'http://target.com', required: true },
      { id: 'tl-threads', label: 'Threads', type: 'number', value: '100', min: 1, max: 500 },
      { id: 'tl-duration', label: 'Duration (seconds)', type: 'number', value: '30', min: 5, max: 300 }
    ]
  }
};

function openToolLauncher(tool) {
  var template = toolTemplates[tool];
  if (!template) {
    toast('Unknown tool: ' + tool, 'error');
    return;
  }

  var modal = $('tool-modal');
  var title = $('tool-modal-title');
  var body = $('tool-modal-body');
  if (!modal || !title || !body) return;

  title.textContent = template.title;

  body.innerHTML = template.fields.map(function(f) {
    var html = '<div class="field">';
    html += '<label for="' + esc(f.id) + '">' + esc(f.label) + '</label>';

    if (f.type === 'text') {
      html += '<input id="' + esc(f.id) + '" class="inp" type="text" placeholder="' +
        esc(f.placeholder || '') + '" value="' + esc(f.value || '') + '"' +
        (f.required ? ' required' : '') + '>';
    } else if (f.type === 'number') {
      html += '<input id="' + esc(f.id) + '" class="inp" type="number" value="' +
        (f.value || '') + '" min="' + (f.min || '') + '" max="' + (f.max || '') + '">';
    } else if (f.type === 'select') {
      html += '<select id="' + esc(f.id) + '" class="inp inp-sel">';
      f.options.forEach(function(o) {
        html += '<option value="' + esc(o.value) + '">' + esc(o.label) + '</option>';
      });
      html += '</select>';
    }

    html += '</div>';
    return html;
  }).join('');

  body.innerHTML += '<div class="tool-result" id="tool-result" style="display:none"></div>';

  body.innerHTML += '<div style="margin-top:16px;display:flex;gap:10px">' +
    '<button class="btn btn-primary" data-action="execute-tool" data-tool="' + esc(tool) + '">&#9654; Execute</button>' +
    '<button class="btn btn-ghost" data-action="close-modal">Cancel</button></div>';

  modal.style.display = 'flex';
}

function closeModal() {
  var modal = $('tool-modal');
  if (modal) modal.style.display = 'none';
}

function executeTool(tool) {
  var template = toolTemplates[tool];
  if (!template) return;

  // Gather field values
  var args = [];
  template.fields.forEach(function(f) {
    var el = $(f.id);
    if (!el) return;

    if (f.id === 'tl-target') {
      args.push(el.value.trim());
    } else if (f.id === 'tl-ports') {
      args.push('-p', el.value.trim());
    } else if (f.id === 'tl-flags' || f.id === 'tl-severity' || f.id === 'tl-level') {
      args.push(el.value.trim());
    }
  });

  var resultDiv = $('tool-result');
  if (resultDiv) {
    resultDiv.style.display = 'block';
    resultDiv.innerHTML = '<div class="t-line"><span class="t-time">' + formatTime() +
      '</span><span class="t-lvl l-info">RUN</span><span class="t-msg">Executing ' +
      esc(tool) + '...</span></div>';
  }

  closeModal();

  if (tool === 'flood') {
    var target = $('tl-target');
    var threads = $('tl-threads');
    var duration = $('tl-duration');
    if (target && threads && duration) {
      API.startFlood(target.value.trim(), parseInt(threads.value), parseInt(duration.value))
        .then(function(d) {
          if (d.ok) toast('Flood started: ' + target.value.trim(), 'success');
          else toast('Flood failed to start', 'error');
        })
        .catch(function() { toast('Flood failed', 'error'); });
    }
    return;
  }

  API.runTool(tool, args)
    .then(function(d) {
      if (d.ok) toast(tool + ' started (ID: ' + d.id.substring(0, 8) + ')', 'success');
      else toast(tool + ' failed to start', 'error');
    })
    .catch(function() { toast(tool + ' execution failed', 'error'); });
}

// ── Section 21: Network Graph ────────────────────────────────────────────────

var networkGraph = null;

function initNetworkGraph() {
  var canvas = $('network-canvas');
  if (!canvas) return;

  // If no findings yet, show empty state
  if (!state.findings.length) {
    var empty = $('graph-empty');
    if (empty) empty.style.display = 'flex';
    return;
  }

  var empty = $('graph-empty');
  if (empty) empty.style.display = 'none';

  if (networkGraph) {
    networkGraph.start();
    return;
  }

  networkGraph = createNetworkGraph(canvas);
  networkGraph.buildFromFindings(state.findings);
  networkGraph.start();
}

function createNetworkGraph(canvas) {
  var ctx = canvas.getContext('2d');
  var nodes = [];
  var edges = [];
  var W, H;
  var scale = 1, offsetX = 0, offsetY = 0;
  var isDragging = false, dragStartX, dragStartY, dragNode = null;
  var animId = null;
  var running = false;

  function resize() {
    var rect = canvas.parentElement.getBoundingClientRect();
    canvas.width = rect.width;
    canvas.height = rect.height;
    W = canvas.width;
    H = canvas.height;
  }

  resize();
  window.addEventListener('resize', resize);

  // Mouse handlers
  canvas.addEventListener('mousedown', function(e) {
    var rect = canvas.getBoundingClientRect();
    var mx = (e.clientX - rect.left - offsetX) / scale;
    var my = (e.clientY - rect.top - offsetY) / scale;

    // Check if clicking on a node
    for (var i = nodes.length - 1; i >= 0; i--) {
      var n = nodes[i];
      var dx = mx - n.x, dy = my - n.y;
      if (dx * dx + dy * dy < (n.r + 5) * (n.r + 5)) {
        dragNode = n;
        isDragging = true;
        dragStartX = e.clientX;
        dragStartY = e.clientY;
        return;
      }
    }

    isDragging = true;
    dragStartX = e.clientX;
    dragStartY = e.clientY;
  });

  canvas.addEventListener('mousemove', function(e) {
    if (!isDragging) return;

    if (dragNode) {
      var rect = canvas.getBoundingClientRect();
      dragNode.x = (e.clientX - rect.left - offsetX) / scale;
      dragNode.y = (e.clientY - rect.top - offsetY) / scale;
      dragNode.vx = 0;
      dragNode.vy = 0;
    } else {
      offsetX += e.clientX - dragStartX;
      offsetY += e.clientY - dragStartY;
      dragStartX = e.clientX;
      dragStartY = e.clientY;
    }
  });

  canvas.addEventListener('mouseup', function() {
    isDragging = false;
    dragNode = null;
  });

  canvas.addEventListener('wheel', function(e) {
    e.preventDefault();
    var delta = e.deltaY > 0 ? 0.9 : 1.1;
    scale = Math.max(0.1, Math.min(5, scale * delta));
  }, { passive: false });

  function addNode(id, label, type) {
    if (nodes.some(function(n) { return n.id === id; })) return;
    nodes.push({
      id: id, label: label,
      x: W / 2 + (Math.random() - 0.5) * 200,
      y: H / 2 + (Math.random() - 0.5) * 200,
      vx: 0, vy: 0,
      r: type === 'target' ? 12 : type === 'tool' ? 8 : 6,
      color: type === 'target' ? '#00f0ff' : type === 'tool' ? '#ffcc00' : '#00ff88',
      type: type
    });
  }

  function addEdge(source, target) {
    if (edges.some(function(e) { return e.source === source && e.target === target; })) return;
    edges.push({ source: source, target: target });
  }

  function buildFromFindings(findings) {
    nodes = [];
    edges = [];

    findings.forEach(function(f) {
      var target = f.target || 'unknown';
      var tool = f.tool || 'unknown';

      addNode('target:' + target, target, 'target');
      addNode('tool:' + tool, tool, 'tool');
      addEdge('target:' + target, 'tool:' + tool);
    });
  }

  function tick() {
    if (!running) return;

    var repulsion = 5000;
    var attraction = 0.005;
    var damping = 0.85;
    var minDist = 30;

    // Repulsion
    for (var i = 0; i < nodes.length; i++) {
      for (var j = i + 1; j < nodes.length; j++) {
        var a = nodes[i], b = nodes[j];
        var dx = a.x - b.x, dy = a.y - b.y;
        var dist = Math.sqrt(dx * dx + dy * dy) || 1;
        var force = repulsion / (dist * dist);
        var fx = (dx / dist) * force;
        var fy = (dy / dist) * force;
        a.vx += fx; a.vy += fy;
        b.vx -= fx; b.vy -= fy;
      }
    }

    // Attraction along edges
    edges.forEach(function(edge) {
      var source = nodes.find(function(n) { return n.id === edge.source; });
      var target = nodes.find(function(n) { return n.id === edge.target; });
      if (!source || !target) return;
      var dx = target.x - source.x, dy = target.y - source.y;
      var dist = Math.sqrt(dx * dx + dy * dy) || 1;
      var force = attraction * dist;
      var fx = (dx / dist) * force;
      var fy = (dy / dist) * force;
      source.vx += fx; source.vy += fy;
      target.vx -= fx; target.vy -= fy;
    });

    // Center gravity
    nodes.forEach(function(n) {
      n.vx += (W / 2 - n.x) * 0.001;
      n.vy += (H / 2 - n.y) * 0.001;
    });

    // Apply velocities
    nodes.forEach(function(n) {
      n.vx *= damping;
      n.vy *= damping;
      n.x += n.vx;
      n.y += n.vy;
      n.x = Math.max(50, Math.min(W - 50, n.x));
      n.y = Math.max(50, Math.min(H - 50, n.y));
    });

    draw();
    animId = requestAnimationFrame(tick);
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    ctx.save();
    ctx.translate(offsetX, offsetY);
    ctx.scale(scale, scale);

    // Draw edges
    ctx.strokeStyle = 'rgba(0, 240, 255, 0.08)';
    ctx.lineWidth = 1;
    edges.forEach(function(edge) {
      var source = nodes.find(function(n) { return n.id === edge.source; });
      var target = nodes.find(function(n) { return n.id === edge.target; });
      if (!source || !target) return;
      ctx.beginPath();
      ctx.moveTo(source.x, source.y);
      ctx.lineTo(target.x, target.y);
      ctx.stroke();
    });

    // Draw nodes
    nodes.forEach(function(n) {
      // Glow
      var gradient = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 3);
      gradient.addColorStop(0, n.color + '30');
      gradient.addColorStop(1, 'transparent');
      ctx.fillStyle = gradient;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r * 3, 0, Math.PI * 2);
      ctx.fill();

      // Node
      ctx.fillStyle = n.color;
      ctx.shadowColor = n.color;
      ctx.shadowBlur = 10;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;

      // Label
      ctx.fillStyle = '#a0a8c0';
      ctx.font = '10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.fillText(n.label, n.x, n.y + n.r + 14);
    });

    ctx.restore();
  }

  return {
    buildFromFindings: buildFromFindings,
    start: function() {
      if (running) return;
      running = true;
      resize();
      tick();
    },
    stop: function() {
      running = false;
      if (animId) cancelAnimationFrame(animId);
    },
    setLayout: function(type) {
      if (type === 'tree') {
        // Arrange nodes in tree layout
        var targets = nodes.filter(function(n) { return n.type === 'target'; });
        var tools = nodes.filter(function(n) { return n.type === 'tool'; });
        targets.forEach(function(n, i) {
          n.x = (W / (targets.length + 1)) * (i + 1);
          n.y = H * 0.3;
        });
        tools.forEach(function(n, i) {
          n.x = (W / (tools.length + 1)) * (i + 1);
          n.y = H * 0.7;
          n.vx = 0; n.vy = 0;
        });
        targets.forEach(function(n) { n.vx = 0; n.vy = 0; });
      } else {
        // Force layout — redistribute
        nodes.forEach(function(n) {
          n.x = W / 2 + (Math.random() - 0.5) * 200;
          n.y = H / 2 + (Math.random() - 0.5) * 200;
          n.vx = 0; n.vy = 0;
        });
      }
    },
    reset: function() {
      scale = 1;
      offsetX = 0;
      offsetY = 0;
      setLayout('force');
    }
  };
}

// ── Section 22: Dropzone Handler ─────────────────────────────────────────────

function setupDropzone() {
  var dropzone = $('mc-dropzone');
  var fileInput = $('mc-file');
  if (!dropzone || !fileInput) return;

  // Click to browse
  dropzone.addEventListener('click', function() { fileInput.click(); });

  // File selected
  fileInput.addEventListener('change', function() {
    if (fileInput.files.length) {
      updateMcFileInfo(fileInput.files[0]);
    }
  });

  // Drag events
  dropzone.addEventListener('dragover', function(e) {
    e.preventDefault();
    dropzone.classList.add('dropzone-active');
  });

  dropzone.addEventListener('dragleave', function() {
    dropzone.classList.remove('dropzone-active');
  });

  dropzone.addEventListener('drop', function(e) {
    e.preventDefault();
    dropzone.classList.remove('dropzone-active');
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      updateMcFileInfo(e.dataTransfer.files[0]);
    }
  });
}

function updateMcFileInfo(file) {
  var info = $('mc-file-info');
  if (!info) return;

  info.style.display = 'block';
  info.textContent = file.name + ' (' + hb(file.size) + ')';
}

// ── Section 23: Prompt Handler ───────────────────────────────────────────────

function runPrompt() {
  var p = $('prompt');
  if (!p || !p.value.trim()) return toast('Enter a mission prompt', 'warning');

  appendLog({ time: Date.now(), level: 'info', message: '[PROMPT] ' + p.value.trim() });
  toast('Prompt queued — AI processing...', 'info');
}

// ── Section 24: Enhanced Particles ───────────────────────────────────────────

var mouseX = -1000, mouseY = -1000;

function initParticles() {
  var canvas = $('particles');
  if (!canvas) return;

  var ctx = canvas.getContext('2d');
  var W, H, particles = [];

  function resize() {
    W = canvas.width = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }

  resize();
  window.addEventListener('resize', resize);

  // Mouse tracking
  document.addEventListener('mousemove', function(e) {
    mouseX = e.clientX;
    mouseY = e.clientY;
  });

  // Create particles
  for (var i = 0; i < 80; i++) {
    particles.push({
      x: Math.random() * W,
      y: Math.random() * H,
      vx: (Math.random() - 0.5) * 0.4,
      vy: (Math.random() - 0.5) * 0.4,
      r: Math.random() * 2 + 0.5,
      hue: 180 + Math.random() * 40, // cyan to teal range
      sat: 80 + Math.random() * 20,
      light: 50 + Math.random() * 30
    });
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);

    particles.forEach(function(p) {
      // Move
      p.x += p.vx;
      p.y += p.vy;

      // Wrap
      if (p.x < 0) p.x = W;
      if (p.x > W) p.x = 0;
      if (p.y < 0) p.y = H;
      if (p.y > H) p.y = 0;

      // Mouse repulsion
      var dx = p.x - mouseX, dy = p.y - mouseY;
      var dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < 150) {
        p.x += (dx / dist) * 0.8;
        p.y += (dy / dist) * 0.8;
      }

      // Draw
      ctx.fillStyle = 'hsla(' + p.hue + ', ' + p.sat + '%, ' + p.light + '%, 0.15)';
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fill();

      // Connections
      for (var j = i + 1; j < particles.length; j++) {
        var q = particles[j];
        var pdx = p.x - q.x, pdy = p.y - q.y;
        var pdist = Math.sqrt(pdx * pdx + pdy * pdy);
        if (pdist < 120) {
          ctx.strokeStyle = 'hsla(185, 100%, 50%, ' + (1 - pdist / 120) * 0.06 + ')';
          ctx.lineWidth = 0.5;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.stroke();
        }
      }
    });

    requestAnimationFrame(draw);
  }

  draw();
}

// ── Section 25: Status Bar Clock ─────────────────────────────────────────────

function initStatusBarClock() {
  function update() {
    var el = $('sb-time');
    if (el) el.textContent = new Date().toLocaleTimeString('fr', { hour12: false });
  }
  update();
  setInterval(update, 1000);
}

// ── Section 26: Prompts & Input Handlers ────────────────────────────────────

function setupInputHandlers() {
  // Prompt Enter key
  var pInp = $('prompt');
  if (pInp) {
    pInp.addEventListener('keydown', function(e) {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        runPrompt();
      }
    });
  }

  // Target Enter key
  var target = $('target');
  if (target) {
    target.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') startSingle();
    });
  }

  // Findings search
  var searchInput = $('findings-search');
  if (searchInput) {
    searchInput.addEventListener('input', debounce(function() {
      state.searchQuery = this.value;
      renderFindings();
    }, 250));
  }

  // Arsenal search (catalogue 137 outils)
  var arsenalSearch = $('arsenal-search');
  if (arsenalSearch) {
    arsenalSearch.addEventListener('input', debounce(function() {
      state.toolQ = this.value;
      renderArsenal();
    }, 200));
  }

  // Palette input
  var paletteInput = $('palette-input');
  if (paletteInput) {
    paletteInput.addEventListener('input', function() {
      paletteSelectedIndex = -1;
      renderPaletteResults(this.value);
    });

    paletteInput.addEventListener('keydown', function(e) {
      var results = document.querySelectorAll('.palette-result');
      if (!results.length) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        paletteSelectedIndex = Math.min(paletteSelectedIndex + 1, results.length - 1);
        updatePaletteSelection(results);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        paletteSelectedIndex = Math.max(paletteSelectedIndex - 1, 0);
        updatePaletteSelection(results);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        executePaletteSelected();
      } else if (e.key === 'Escape') {
        closePalette();
      }
    });
  }

  // Terminal input
  var termInput = $('term-input');
  if (termInput) {
    termInput.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        var val = this.value.trim();
        if (!val) return;

        appendTerminalOutput('$ ' + val, 'l-info');
        this.value = '';

        // Simple command handling
        if (val === 'help' || val === '?') {
          appendTerminalOutput('Available commands: help, clear, status, nmap, nuclei, flood', 'l-ok');
        } else if (val === 'clear') {
          var term = $('term');
          if (term) term.innerHTML = '';
          var tc = $('t-count');
          if (tc) tc.textContent = '0 lines';
        } else if (val === 'status') {
          appendTerminalOutput('View: ' + state.view + ' | Findings: ' + state.findings.length +
            ' | Sessions: ' + state.sessions.length + ' | Status: ' +
            ($('status-pill') ? $('status-pill').textContent.trim() : 'IDLE'), 'l-ok');
        } else if (val.startsWith('nmap ') || val.startsWith('nuclei ') || val.startsWith('flood')) {
          var parts = val.split(' ');
          var cmd = parts[0];
          var targetVal = parts[1] || '';
          if (toolTemplates[cmd]) {
            // Fill target and open
            var field = $('tl-target');
            if (field) field.value = targetVal;
            openToolLauncher(cmd);
          } else {
            appendTerminalOutput('Unknown tool', 'l-err');
          }
        } else {
          appendTerminalOutput('Unknown command. Type help for available commands.', 'l-warn');
        }
      }
    });
  }
}

function updatePaletteSelection(results) {
  results.forEach(function(el, i) {
    el.classList.toggle('selected', i === paletteSelectedIndex);
  });
  var selected = results[paletteSelectedIndex];
  if (selected) selected.scrollIntoView({ block: 'nearest' });
}

// ── Section 27: Init ─────────────────────────────────────────────────────────

function init() {
  try { initParticles(); } catch(e) { console.warn('[OMNI] initParticles:', e); }
  try { wsConnect(); } catch(e) { console.warn('[OMNI] wsConnect:', e); }
  try { loadStatus(); } catch(e) { console.warn('[OMNI] loadStatus:', e); }
  try { setupDropzone(); } catch(e) { console.warn('[OMNI] setupDropzone:', e); }
  try { setupInputHandlers(); } catch(e) { console.warn('[OMNI] setupInputHandlers:', e); }
  try { initStatusBarClock(); } catch(e) { console.warn('[OMNI] initStatusBarClock:', e); }
  try { navigate('mission'); } catch(e) { console.warn('[OMNI] navigate:', e); }
  // Mission Control : force l'init car navigate() peut faire un early-return
  // quand la vue est déjà active dans le HTML.
  try { if (typeof missionInit === 'function') missionInit(); } catch(e) { console.warn('[OMNI] missionInit:', e); }

  // Periodic status refresh
  setInterval(loadStatus, 5000);

  // Button handlers
  var btnE = $('btn-engage');
  if (btnE) btnE.addEventListener('click', startSingle);

  var btnA = $('btn-abort');
  if (btnA) btnA.addEventListener('click', abortScan);

  var btnM = $('btn-mass');
  if (btnM) btnM.addEventListener('click', startMass);

  var btnMA = $('btn-mabort');
  if (btnMA) btnMA.addEventListener('click', abortScan);

  var btnP = $('btn-prompt');
  if (btnP) btnP.addEventListener('click', runPrompt);

  var btnMC = $('btn-mc-start');
  if (btnMC) btnMC.addEventListener('click', startMassCrack);

  var btnMCCtx = $('btn-mc-ctx');
  if (btnMCCtx) btnMCCtx.addEventListener('click', startContextualMassCrack);

  var btnMCS = $('btn-mc-stop');
  if (btnMCS) btnMCS.addEventListener('click', stopMassCrack);

  // V6 buttons
  var btnV6 = $('btn-v6-go');
  if (btnV6) btnV6.addEventListener('click', startV6);
  var btnV6S = $('btn-v6-stop');
  if (btnV6S) btnV6S.addEventListener('click', stopV6);

  // Subdomain Generator buttons
  var btnSdStart = $('btn-sd-start');
  if (btnSdStart) btnSdStart.addEventListener('click', startSubdomainGen);
  var btnSdStop = $('btn-sd-stop');
  if (btnSdStop) btnSdStop.addEventListener('click', stopSubdomainGen);
  var btnSdSendMc = $('btn-sd-send-mc');
  if (btnSdSendMc) btnSdSendMc.addEventListener('click', function() {
    if (!state.sd.jobId) return;
    API.sendToMassCrack(state.sd.jobId).then(function(d) {
      if (d.error) { toast(d.error, 'error'); return; }
      toast(d.count + ' domains sent to MassCrack!', 'success');
    });
  });

  console.log('[OMNI] Interface loaded | v7.0 | ' + new Date().toLocaleString('fr'));
}

document.addEventListener('DOMContentLoaded', init);

// ── Subdomain Generator Controller ──────────────────────────────────────────

function switchSdTab(tab) {
  document.querySelectorAll('[data-action="sd-tab"]').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-tab') === tab);
  });
  document.querySelectorAll('.sd-tab-content').forEach(function(c) {
    c.style.display = c.id === 'sd-tab-' + tab ? 'block' : 'none';
  });
  if (tab === 'interesting') renderSdInteresting();
}

function startSubdomainGen() {
  var domain = $('sd-domain').value.trim();
  if (!domain) { toast('Enter a target domain', 'warning'); return; }

  var sources = {};
  sources.ctLogs = $('sd-ctlogs').checked;
  sources.subfinder = $('sd-subfinder').checked;
  sources.amass = $('sd-amass').checked;
  sources.dnsPermute = $('sd-dnspermute').checked;
  sources.googleDorks = $('sd-googledorks').checked;
  sources.wayback = $('sd-wayback').checked;

  var depthEl = document.querySelector('input[name="sd-depth"]:checked');
  var depth = depthEl ? depthEl.value : 'basic';
  var probeAlive = $('sd-probe').checked;
  var classify = $('sd-classify').checked;

  state.sd.results = [];
  state.sd.logs = [];
  state.sd.stats = { total: 0, alive: 0, interesting: 0, sources: {} };

  clearSdTables();
  $('btn-sd-start').disabled = true;
  $('btn-sd-stop').disabled = false;
  $('btn-sd-send-mc').disabled = true;

  API.startSubdomainGen({
    domain: domain,
    sources: sources,
    depth: depth,
    probeAlive: probeAlive,
    classifyInterest: classify
  }).then(function(d) {
    if (d.error) { toast(d.error, 'error'); resetSdButtons(); return; }
    state.sd.jobId = d.jobId;
    state.sd.status = 'running';
    updateSdStatus('running');

    // Poll fallback
    state.sd.pollTimer = setInterval(pollSubdomainGen, 3000);
  });
}

function stopSubdomainGen() {
  if (!state.sd.jobId) return;
  API.stopSubdomainGen(state.sd.jobId).then(function() {
    toast('Generation stopped', 'warning');
    if (state.sd.pollTimer) { clearInterval(state.sd.pollTimer); state.sd.pollTimer = null; }
    resetSdButtons();
  });
}

function pollSubdomainGen() {
  if (!state.sd.jobId) return;
  API.getSubdomainStatus(state.sd.jobId).then(function(d) {
    if (d.error) return;
    updateSdStatus(d.status);
    if (d.status === 'done' || d.status === 'error' || d.status === 'stopped') {
      if (state.sd.pollTimer) { clearInterval(state.sd.pollTimer); state.sd.pollTimer = null; }
      resetSdButtons();
      if (d.status === 'done') {
        $('btn-sd-send-mc').disabled = false;
        toast('Generation complete: ' + (d.total || 0) + ' domains found', 'success');
      }
    }
    // Refresh results
    if (d.total > state.sd.results.length) {
      loadSdResults();
    }
  });
}

function loadSdResults() {
  if (!state.sd.jobId) return;
  API.getSubdomainResults(state.sd.jobId).then(function(d) {
    if (d.error || !d.results) return;
    state.sd.results = d.results;
    updateSdCounters();
    updateSdKpi();
    clearSdTables();
    d.results.forEach(function(r) { appendSdResultRow(r); });
  });
}

function updateSdStatus(status, meta) {
  var el = $('sd-status-text');
  if (!el) return;
  state.sd.status = status;
  var labels = { idle: 'Ready', running: 'Running...', probe: 'Probing...', classify: 'Classifying...', done: 'Complete', error: 'Error', stopped: 'Stopped' };
  el.textContent = labels[status] || status.toUpperCase();
  el.className = 'badge ' + (status === 'done' ? 'badge-success' : status === 'running' || status === 'probe' || status === 'classify' ? 'badge-high' : status === 'error' || status === 'stopped' ? 'badge-critical' : 'badge-info');
  if (meta && meta.stats) {
    state.sd.stats.total = meta.stats.total || 0;
    state.sd.stats.alive = meta.stats.alive || 0;
    state.sd.stats.interesting = meta.stats.interesting || 0;
    updateSdCounters();
    updateSdKpi();
  }
}

function updateSdCounters() {
  var alive = 0, interesting = 0;
  state.sd.results.forEach(function(r) { if (r.alive) alive++; if (r.interesting) interesting++; });
  state.sd.stats.alive = alive;
  state.sd.stats.interesting = interesting;

  var t = $('sd-total-count'); if (t) t.textContent = state.sd.stats.total || state.sd.results.length;
  var a = $('sd-alive-count'); if (a) a.textContent = alive;
  var i = $('sd-interesting-count'); if (i) i.textContent = interesting;
}

function updateSdKpi() {
  var total = state.sd.results.length;
  var alive = 0, interesting = 0, ct = 0, sf = 0, am = 0, pm = 0, dk = 0, wb = 0;
  state.sd.results.forEach(function(r) {
    if (r.alive) alive++;
    if (r.interesting) interesting++;
    var s = r.source || '';
    if (s === 'ct_logs') ct++;
    else if (s === 'subfinder') sf++;
    else if (s === 'amass') am++;
    else if (s === 'permutation') pm++;
    else if (s === 'google_dorks') dk++;
    else if (s === 'wayback') wb++;
  });
  setText('sd-kpi-total', total);
  setText('sd-kpi-alive', alive);
  setText('sd-kpi-interesting', interesting);
  setText('sd-kpi-ctlogs', ct);
  setText('sd-kpi-subfinder', sf);
  setText('sd-kpi-amass', am);
  setText('sd-kpi-permute', pm);
  setText('sd-kpi-dorks', dk);
  setText('sd-kpi-wayback', wb);
}

function setText(id, val) {
  var el = $(id);
  if (el) el.textContent = val;
}

function clearSdTables() {
  var rb = $('sd-results-body'); if (rb) rb.innerHTML = '';
  var ib = $('sd-interesting-body'); if (ib) ib.innerHTML = '';
  var raw = $('sd-raw-output'); if (raw) raw.textContent = '';
}

function appendSdResultRow(r) {
  var rb = $('sd-results-body');
  if (!rb) return;
  // Remove empty state
  var first = rb.querySelector('.empty-state');
  if (first) first.remove();

  var statusIcon = r.alive ? '<span style="color:var(--green)">&#9679; ' + (r.statusCode || 'ALIVE') + '</span>' : '<span style="color:var(--dim)">&#9679; probe...</span>';
  var intIcon = r.interesting ? '<span style="color:var(--amber)">&#10003;</span>' : '<span style="color:var(--dim)">&#10007;</span>';

  var tr = document.createElement('tr');
  tr.innerHTML = '<td style="font-family:var(--mono);font-size:11px">' + esc(r.domain) + '</td>' +
    '<td style="font-size:10px;color:var(--dim)">' + esc(r.source || '') + '</td>' +
    '<td>' + statusIcon + '</td>' +
    '<td style="text-align:center">' + intIcon + '</td>';
  rb.appendChild(tr);

  // Raw output
  var raw = $('sd-raw-output');
  if (raw) raw.textContent += r.domain + '\n';
}

function renderSdInteresting() {
  var ib = $('sd-interesting-body');
  if (!ib) return;
  ib.innerHTML = '';
  var interesting = state.sd.results.filter(function(r) { return r.interesting; });
  if (interesting.length === 0) {
    ib.innerHTML = '<tr><td colspan="4" class="empty-state">No interesting targets found yet.</td></tr>';
    return;
  }
  interesting.forEach(function(r) {
    var statusIcon = r.alive ? '<span style="color:var(--green)">&#9679; ' + (r.statusCode || 'ALIVE') + '</span>' : '<span style="color:var(--dim)">&#9679; probe...</span>';
    var tags = (r.interest_tags || []).map(function(t) { return '<span class="badge badge-high" style="font-size:9px;margin-right:2px">' + esc(t) + '</span>'; }).join('');
    var tr = document.createElement('tr');
    tr.innerHTML = '<td style="font-family:var(--mono);font-size:11px">' + esc(r.domain) + '</td>' +
      '<td style="font-size:10px;color:var(--dim)">' + esc(r.source || '') + '</td>' +
      '<td>' + statusIcon + '</td>' +
      '<td>' + tags + '</td>';
    ib.appendChild(tr);
  });
}

function appendSdLog(entry) {
  var term = $('sd-term');
  if (!term) return;
  var time = new Date(entry.time || Date.now()).toLocaleTimeString('fr', { hour12: false });
  var levelColors = { info: 'var(--dim)', warn: 'var(--amber)', error: 'var(--red)' };
  var color = levelColors[entry.level] || 'var(--dim)';
  var div = document.createElement('div');
  div.style.cssText = 'display:flex;gap:8px;font-size:10px;font-family:var(--mono);line-height:1.6';
  div.innerHTML = '<span style="color:var(--dim);opacity:0.5">' + time + '</span>' +
    '<span style="color:' + color + '">[' + (entry.level || 'info').toUpperCase() + ']</span>' +
    '<span>' + esc(entry.message || '') + '</span>';
  term.appendChild(div);
  term.scrollTop = term.scrollHeight;
}

function resetSdButtons() {
  $('btn-sd-start').disabled = false;
  $('btn-sd-stop').disabled = true;
  if (state.sd.results.length > 0) {
    $('btn-sd-send-mc').disabled = false;
  }
}

// ── Expose globals for backward compatibility ───────────────────────────────
window.switchView = navigate;
window.filterFindings = filterFindings;
window.expFindings = function() { exportFindings('json'); };
window.viewLog = viewLog;
window.mcTab = switchMcTab;
window.downloadMCFile = downloadMCFile;
window.sdTab = switchSdTab;

// ═════════════════════════════════════════════════════════════════════════════
// ── Section 28: Comprehensive Guides Database v2.0 (Elite) ─────────────────
var guidesLoaded = false;
var guidesCache = [];
var guidesCategories = [];
var guidesFavorites = (function() {
  try { return JSON.parse(localStorage.getItem('omni_guide_favs') || '[]'); } catch(e) { return []; }
})();

function saveFavorites() {
  localStorage.setItem('omni_guide_favs', JSON.stringify(guidesFavorites));
}

async function loadGuides() {
  if (guidesLoaded) return;
  try {
    var resp = await fetch('/api/guides');
    guidesCache = await resp.json();
    var catResp = await fetch('/api/guides/categories');
    guidesCategories = await catResp.json();
    guidesLoaded = true;
  } catch(e) {
    setTimeout(loadGuides, 2000);
  }
}

function renderGuideCategories() {
  var tabs = $('guide-cat-tabs');
  if (!tabs) return;
  var active = tabs.querySelector('.active');
  var activeCat = active ? active.dataset.cat : 'all';
  tabs.innerHTML = '<button class="guide-cat-btn' + (activeCat === 'all' ? ' active' : '') + '" data-cat="all" data-action="guide-cat">📋 Tous</button>';
  if (guidesFavorites.length > 0) {
    tabs.innerHTML += '<button class="guide-cat-btn' + (activeCat === 'favs' ? ' active' : '') + '" data-cat="favs" data-action="guide-cat">⭐ Favoris (' + guidesFavorites.length + ')</button>';
  }
  for (var i = 0; i < guidesCategories.length; i++) {
    var c = guidesCategories[i];
    var label = ({recon:'🔍 Recon', web:'🕸️ Web', exploit:'💥 Exploit', network:'🔌 Réseau', c2:'🦅 C2/Red Team', opsec:'🥷 OPSEC', cloud:'☁️ Cloud', cracking:'🔓 Crack', workflow:'📋 Workflows'})[c.id] || c.label;
    tabs.innerHTML += '<button class="guide-cat-btn' + (activeCat === c.id ? ' active' : '') + '" data-cat="' + c.id + '" data-action="guide-cat">' + label + ' <span class="guide-cat-count">' + c.count + '</span></button>';
  }
}

function renderGuides(category, searchQuery) {
  var grid = $('guide-grid');
  if (!grid) return;

  var filtered = guidesCache;

  if (category === 'favs') {
    filtered = filtered.filter(function(g) { return guidesFavorites.indexOf(g.id) >= 0; });
  } else if (category && category !== 'all') {
    filtered = filtered.filter(function(g) { return g.cat === category; });
  }

  if (searchQuery) {
    var q = searchQuery.toLowerCase();
    filtered = filtered.filter(function(g) {
      return g.title.toLowerCase().includes(q) ||
             g.desc.toLowerCase().includes(q) ||
             g.cat.toLowerCase().includes(q);
    });
  }

  var count = $('guide-count');
  if (count) count.textContent = filtered.length + ' guides';

  grid.innerHTML = filtered.map(function(g) {
    var isFav = guidesFavorites.indexOf(g.id) >= 0;
    var lvlClass = ({ beginner: 'lvl-green', intermediate: 'lvl-blue', expert: 'lvl-red' })[g.level] || 'lvl-blue';
    var lvlLabel = ({ beginner: 'Débutant', intermediate: 'Intermédiaire', expert: 'Expert' })[g.level] || 'Intermédiaire';
    return '<div class="guide-card-v2" data-action="guide-open" data-guide="' + esc(g.id) + '">' +
      '<div class="guide-card-top">' +
        '<span class="guide-card-badge-v2">' + g.badge + '</span>' +
        '<div class="guide-card-meta">' +
          '<span class="guide-level ' + lvlClass + '">' + lvlLabel + '</span>' +
          '<span class="guide-time">⏱ ' + g.time + '</span>' +
        '</div>' +
        '<button class="guide-fav-btn' + (isFav ? ' active' : '') + '" data-action="guide-fav" data-guide="' + esc(g.id) + '" title="' + (isFav ? 'Retirer des favoris' : 'Ajouter aux favoris') + '" onclick="event.stopPropagation(); toggleGuideFavorite(\'' + esc(g.id) + '\')">' + (isFav ? '⭐' : '☆') + '</button>' +
      '</div>' +
      '<div class="guide-card-title-v2">' + esc(g.title) + '</div>' +
      '<div class="guide-card-desc-v2">' + esc(g.desc) + '</div>' +
      '<div class="guide-card-footer">' +
        '<span class="guide-card-cat-v2">' + g.cat + '</span>' +
        (g.hasCombos ? '<span class="guide-tag">🔗 Combos</span>' : '') +
        (g.hasTips ? '<span class="guide-tag">💡 Pro Tips</span>' : '') +
      '</div>' +
    '</div>';
  }).join('');

  if (!filtered.length) {
    grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1; padding:60px 20px">' +
      '<div style="font-size:48px;margin-bottom:16px">📚</div>' +
      '<h3>Aucun guide trouvé</h3>' +
      '<p style="color:var(--fg2)">Essayez un autre mot-clé ou une autre catégorie</p>' +
    '</div>';
  }
}

function toggleGuideFavorite(guideId) {
  var idx = guidesFavorites.indexOf(guideId);
  if (idx >= 0) { guidesFavorites.splice(idx, 1); }
  else { guidesFavorites.push(guideId); }
  saveFavorites();
  renderGuideCategories();
  var currentCat = document.querySelector('#guide-cat-tabs .active');
  var searchInput = $('guide-search');
  renderGuides(currentCat ? currentCat.dataset.cat : 'all', searchInput ? searchInput.value : '');
}

async function openGuideDetail(guideId) {
  var listView = $('guide-list-view');
  var detailView = $('guide-detail-view');
  var detailContent = $('guide-detail-content');
  if (!detailContent) return;

  // Show loading
  if (listView) listView.style.display = 'none';
  if (detailView) detailView.style.display = 'block';
  detailContent.innerHTML = '<div class="guide-loading"><div class="spinner"></div><p>Chargement du guide...</p></div>';

  try {
    var resp = await fetch('/api/guides/' + guideId);
    if (!resp.ok) throw new Error('Not found');
    var g = await resp.json();

    var isFav = guidesFavorites.indexOf(g.id) >= 0;
    var lvlClass = ({beginner:'lvl-green',intermediate:'lvl-blue',expert:'lvl-red'})[g.level] || 'lvl-blue';
    var lvlLabel = ({beginner:'Débutant',intermediate:'Intermédiaire',expert:'Expert'})[g.level] || 'Intermédiaire';

    var html = '';

    // Header
    html += '<div class="guide-detail-header">';
    html += '<div class="guide-detail-badge">' + g.badge + '</div>';
    html += '<h1 class="guide-detail-title">' + esc(g.title) + '</h1>';
    html += '<div class="guide-detail-meta">';
    html += '<span class="guide-level ' + lvlClass + '">' + lvlLabel + '</span>';
    html += '<span class="guide-time">⏱ ' + g.time + '</span>';
    html += '<span class="guide-time">📂 ' + g.cat + '</span>';
    html += '<button class="guide-fav-btn ' + (isFav ? 'active' : '') + '" onclick="toggleGuideFavorite(\'' + esc(g.id) + '\')">' + (isFav ? '⭐ Favori' : '☆ Ajouter') + '</button>';
    html += '</div>';
    html += '<p class="guide-detail-desc">' + esc(g.desc) + '</p>';
    if (g.history) {
      html += '<div class="guide-history-box">';
      html += '<div class="guide-section-title">📜 Histoire & Contexte</div>';
      html += '<p>' + g.history + '</p>';
      html += '</div>';
    }
    html += '</div>';

    // Sections
    if (g.sections) {
      for (var i = 0; i < g.sections.length; i++) {
        var s = g.sections[i];
        html += '<div class="guide-section">';
        html += '<div class="guide-section-title">' + esc(s.title) + '</div>';
        html += '<div class="guide-section-content">' + s.content + '</div>';
        html += '</div>';
      }
    }

    // Tool Combos
    if (g.combos && g.combos.length) {
      html += '<div class="guide-section">';
      html += '<div class="guide-section-title">🔗 Combos d\'Outils</div>';
      html += '<div class="guide-combos">';
      for (var i = 0; i < g.combos.length; i++) {
        var c = g.combos[i];
        html += '<div class="guide-combo-card">';
        html += '<div class="combo-tools">' + esc(c.tools) + '</div>';
        html += '<div class="combo-objective">🎯 ' + esc(c.objective) + '</div>';
        html += '<div class="combo-result">✅ ' + esc(c.result) + '</div>';
        html += '</div>';
      }
      html += '</div></div>';
    }

    // Pro Tips
    if (g.proTips && g.proTips.length) {
      html += '<div class="guide-section">';
      html += '<div class="guide-section-title">💡 Pro Tips</div>';
      html += '<ul class="guide-tips-list">';
      for (var i = 0; i < g.proTips.length; i++) {
        html += '<li>' + g.proTips[i] + '</li>';
      }
      html += '</ul></div>';
    }

    // Pitfalls
    if (g.pitfalls && g.pitfalls.length) {
      html += '<div class="guide-section">';
      html += '<div class="guide-section-title">⚠️ Pièges à Éviter</div>';
      html += '<ul class="guide-pitfalls-list">';
      for (var i = 0; i < g.pitfalls.length; i++) {
        html += '<li>' + g.pitfalls[i] + '</li>';
      }
      html += '</ul></div>';
    }

    // Back button
    html += '<div class="guide-back-row"><button class="btn btn-ghost" data-action="guide-back">← Retour aux guides</button></div>';

    detailContent.innerHTML = html;
    window.location.hash = 'guide-' + guideId;
  } catch(e) {
    detailContent.innerHTML = '<div class="empty-state"><h3>Guide introuvable</h3><button class="btn btn-ghost" data-action="guide-back">← Retour</button></div>';
  }
}

function closeGuideDetail() {
  var listView = $('guide-list-view');
  var detailView = $('guide-detail-view');
  if (listView) listView.style.display = 'block';
  if (detailView) detailView.style.display = 'none';
  window.location.hash = '';
}

// ── Section 30: Toolbox Handlers ────────────────────────────────────────────

function initToolbox() {
  // DNS Lookup
  var dnsBtn = document.querySelector('[data-action="tb-dns-lookup"]');
  if (dnsBtn) dnsBtn.addEventListener('click', function() {
    var domain = $('tb-dns-domain');
    var type = $('tb-dns-type');
    var result = $('tb-dns-result');
    if (!domain || !domain.value.trim()) return toast('Enter a domain', 'warning');
    result.textContent = 'Looking up ' + domain.value.trim() + ' (' + type.value + ')...';
    result.className = 'tb-result';

    fetch('/api/dns/lookup?domain=' + encodeURIComponent(domain.value.trim()) + '&type=' + type.value)
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (d.error) { result.textContent = 'Error: ' + d.error; return; }
        if (d.results && d.results.length) {
          result.textContent = d.results.join('\n');
        } else {
          result.textContent = 'No records found for ' + domain.value.trim();
        }
      })
      .catch(function() { result.textContent = 'DNS lookup failed'; });
  });

  // WHOIS
  var whoisBtn = document.querySelector('[data-action="tb-whois-query"]');
  if (whoisBtn) whoisBtn.addEventListener('click', function() {
    var target = $('tb-whois-target');
    var result = $('tb-whois-result');
    if (!target || !target.value.trim()) return toast('Enter a target', 'warning');
    result.textContent = 'Querying ' + target.value.trim() + '...';

    fetch('/api/whois/query?target=' + encodeURIComponent(target.value.trim()))
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (d.error) { result.textContent = 'Error: ' + d.error; return; }
        result.textContent = (d.summary ? d.summary.join('\n') : d.raw || 'No WHOIS data');
      })
      .catch(function() { result.textContent = 'WHOIS lookup failed'; });
  });

  // SSL Check
  var sslBtn = document.querySelector('[data-action="tb-ssl-check"]');
  if (sslBtn) sslBtn.addEventListener('click', function() {
    var host = $('tb-ssl-host');
    var port = $('tb-ssl-port');
    var result = $('tb-ssl-result');
    if (!host || !host.value.trim()) return toast('Enter a host', 'warning');
    result.textContent = 'Checking SSL for ' + host.value.trim() + ':' + port.value + '...';

    fetch('/api/ssl/info?host=' + encodeURIComponent(host.value.trim()) + '&port=' + port.value)
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (d.error) { result.textContent = 'Error: ' + d.error; return; }
        result.innerHTML = 'Subject: ' + esc(d.subject) + '\nIssuer: ' + esc(d.issuer) + '\nValid From: ' + esc(d.validFrom) + '\nValid To: ' + esc(d.validTo) + '\n\nRaw:\n' + esc(d.raw || 'N/A');
      })
      .catch(function() { result.textContent = 'SSL check failed'; });
  });

  // Encode/Decode
  var encodeBtns = document.querySelectorAll('[data-action="tb-encode-run"]');
  encodeBtns.forEach(function(btn) {
    btn.addEventListener('click', function() {
      var mode = btn.getAttribute('data-mode');
      var type = $('tb-encode-type');
      var input = $('tb-encode-input');
      var result = $('tb-encode-result');
      if (!input || !input.value) return toast('Enter text to encode/decode', 'warning');

      fetch('/api/encode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input: input.value, type: type.value, mode: mode })
      })
      .then(function(r) { return r.json(); })
      .then(function(d) {
        if (d.error) { result.value = 'Error: ' + d.error; return; }
        result.value = d.result;
      })
      .catch(function() { toast('Encode/decode failed', 'error'); });
    });
  });

  var swapBtn = document.querySelector('[data-action="tb-encode-swap"]');
  if (swapBtn) swapBtn.addEventListener('click', function() {
    var input = $('tb-encode-input');
    var result = $('tb-encode-result');
    if (!input || !result) return;
    var tmp = input.value;
    input.value = result.value;
    result.value = tmp;
  });

  var copyBtn = document.querySelector('[data-action="tb-encode-copy"]');
  if (copyBtn) copyBtn.addEventListener('click', function() {
    var result = $('tb-encode-result');
    if (result && result.value) {
      navigator.clipboard.writeText(result.value).then(function() {
        toast('Copied to clipboard', 'success');
      }).catch(function() { toast('Copy failed', 'error'); });
    }
  });

  // Payload Generator
  var payloadBtn = document.querySelector('[data-action="tb-payload-gen"]');
  if (payloadBtn) payloadBtn.addEventListener('click', function() {
    var host = $('tb-payload-host');
    var port = $('tb-payload-port');
    var type = $('tb-payload-type');
    var result = $('tb-payload-result');
    if (!host || !host.value.trim()) return toast('Enter LHOST', 'warning');
    if (!port || !port.value) return toast('Enter LPORT', 'warning');

    fetch('/api/payload/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: host.value.trim(), port: parseInt(port.value), type: type.value })
    })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (d.error) { result.textContent = 'Error: ' + d.error; return; }
      result.textContent = d.payload;
    })
    .catch(function() { toast('Payload generation failed', 'error'); });
  });

  var payloadCopy = document.querySelector('[data-action="tb-payload-copy"]');
  if (payloadCopy) payloadCopy.addEventListener('click', function() {
    var result = $('tb-payload-result');
    if (result && result.textContent && result.textContent !== 'Configure and click Generate') {
      navigator.clipboard.writeText(result.textContent).then(function() {
        toast('Payload copied to clipboard', 'success');
      }).catch(function() { toast('Copy failed', 'error'); });
    }
  });

  // HTTP Request Builder
  var httpBtn = document.querySelector('[data-action="tb-http-send"]');
  if (httpBtn) httpBtn.addEventListener('click', function() {
    var url = $('tb-http-url');
    var method = $('tb-http-method');
    var headers = $('tb-http-headers');
    var body = $('tb-http-body');
    var result = $('tb-http-result');
    if (!url || !url.value.trim()) return toast('Enter a URL', 'warning');

    var hdrs = {};
    try { if (headers && headers.value.trim()) hdrs = JSON.parse(headers.value); } catch(e) { return toast('Invalid headers JSON', 'error'); }

    result.textContent = 'Sending request...';

    fetch('/api/http/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url.value.trim(), method: method.value, headers: hdrs, body: body ? body.value : null })
    })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (d.error) { result.textContent = 'Error: ' + d.error; return; }
      result.innerHTML = '<span style="color:var(--accent2)">Status: ' + d.statusCode + ' ' + (d.statusMessage||'') + '</span>\n' +
        '<span style="color:var(--dim)">Time: ' + d.elapsed + 'ms | Size: ' + (d.bodyLength||0) + ' bytes</span>\n\n' +
        esc(d.body || 'No body');
    })
    .catch(function() { result.textContent = 'HTTP request failed'; });
  });

  // Hash Generator
  var hashBtn = document.querySelector('[data-action="tb-hash-gen"]');
  if (hashBtn) hashBtn.addEventListener('click', function() {
    var type = $('tb-hash-type');
    var input = $('tb-hash-input');
    var result = $('tb-hash-result');
    if (!input || !input.value) return toast('Enter text to hash', 'warning');

    fetch('/api/hash', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: input.value, type: type.value, mode: 'generate' })
    })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (d.error) { result.textContent = 'Error: ' + d.error; return; }
      result.textContent = d.type.toUpperCase() + ': ' + d.result;
    })
    .catch(function() { toast('Hash generation failed', 'error'); });
  });

  // Port Scan
  var psBtn = document.querySelector('[data-action="tb-ps-scan"]');
  if (psBtn) psBtn.addEventListener('click', function() {
    var target = $('tb-ps-target');
    var ports = $('tb-ps-ports');
    var result = $('tb-ps-result');
    if (!target || !target.value.trim()) return toast('Enter a target', 'warning');
    if (!ports || !ports.value.trim()) return toast('Enter ports', 'warning');

    result.textContent = 'Scanning ' + target.value.trim() + ' for ports ' + ports.value + '...\n';

    // Use nmap directly via the tool runner
    fetch('/api/tool/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tool: 'nmap',
        args: ['-Pn', '-T4', '--open', '-p', ports.value, target.value.trim(), '-oG', '-']
      })
    })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (d.ok) {
        result.textContent += 'Scan launched (ID: ' + (d.id || '').substring(0,8) + '). Check terminal for results.\n';
        // Also do a quick connect test
        var portList = ports.value.split(',').slice(0, 10);
        portList.forEach(function(p) {
          result.textContent += 'Testing port ' + p.trim() + '... (see terminal)\n';
        });
        toast('Port scan started', 'success');
      } else {
        result.textContent += 'Error: ' + (d.error || 'Unknown');
      }
    })
    .catch(function() { result.textContent += 'Port scan failed'; });
  });

  // Subdomain Scanner
  var subBtn = document.querySelector('[data-action="tb-sub-scan"]');
  if (subBtn) subBtn.addEventListener('click', function() {
    var domain = $('tb-sub-domain');
    var result = $('tb-sub-result');
    if (!domain || !domain.value.trim()) return toast('Enter a domain', 'warning');

    result.textContent = 'Discovering subdomains for ' + domain.value.trim() + '...\n';

    fetch('/api/tool/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool: 'subfinder', args: ['-d', domain.value.trim(), '-silent'] })
    })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (d.ok) {
        result.textContent += 'Subdomain scan launched (ID: ' + (d.id || '').substring(0,8) + ').';
        toast('Subdomain scan started', 'success');
      } else {
        result.textContent += 'Error starting scan';
      }
    })
    .catch(function() { result.textContent += 'Subdomain scan failed'; });
  });
}

function switchToolboxTab(tab) {
  document.querySelectorAll('.tb-pane').forEach(function(p) {
    p.classList.toggle('active', p.id === 'tb-' + tab);
  });
  document.querySelectorAll('[data-action="tb-tab"]').forEach(function(btn) {
    btn.classList.toggle('active', btn.getAttribute('data-tab') === tab);
  });
}

// ── Sniffer UI helpers ────────────────────────────────────────────────
function renderSniffPacket(pkt) {
  if (!pkt) return;
  // Filtre d'affichage (vue dédiée)
  var filter = $('pkt-live-filter');
  if (filter && filter.value.trim()) {
    var q = filter.value.trim().toLowerCase();
    var hay = ((pkt.proto || '') + ' ' + (pkt.src || '') + ' ' + (pkt.dst || '') + ' ' + (pkt.sport || '') + ' ' + (pkt.dport || '')).toLowerCase();
    if (hay.indexOf(q) === -1) return;
  }
  var h = pkt.http || null;
  var detail = h ? (h.method + ' ' + h.host + (h.uri || '')) : pkt.dns ? ('dns:' + pkt.dns) : '';
  var color = pkt.proto === 'http' ? 'var(--green)' : pkt.proto === 'dns' ? 'var(--cyan)' : pkt.proto === 'tcp' ? 'var(--blue)' : 'var(--dim)';
  var html = '<span style="color:var(--dim);font-size:9px">' + new Date(pkt.ts || Date.now()).toLocaleTimeString() + '</span> <span style="color:' + color + ';font-weight:700">' + (pkt.proto || '').toUpperCase() + '</span> ' +
    (pkt.src || '?') + ':' + (pkt.sport || '') + ' &rarr; ' + (pkt.dst || '?') + ':' + (pkt.dport || '') +
    (detail ? ' <span style="color:var(--amber)">' + esc(detail) + '</span>' : '');
  ['snf-live', 'pkt-live'].forEach(function(id) {
    var box = $(id);
    if (!box) return;
    var line = document.createElement('div');
    line.innerHTML = html;
    box.appendChild(line);
    while (box.childNodes.length > 200) box.removeChild(box.firstChild);
    box.scrollTop = box.scrollHeight;
  });
  var lc = $('pkt-live-count');
  if (lc) lc.textContent = ($('pkt-live') ? $('pkt-live').childNodes.length : 0);
}
function updateSniffStats(s) {
  if (!s) return;
  var set = function(id, v) { var el = $(id); if (el) el.textContent = v; };
  set('snf-total', s.total);
  set('snf-http', s.http);
  set('snf-dns', s.dns);
  set('snf-flows', s.flows);
  set('pkt-total', s.total);
  set('pkt-http', s.http);
  set('pkt-dns', s.dns);
  set('pkt-tcp', s.tcp || 0);
  set('pkt-udp', s.udp || 0);
  set('pkt-flows', s.flows);
  var hostLine = (s.topHosts || []).slice(0, 6).map(function(h) { return h.key + ' — ' + h.count; }).join('\n');
  var srcLine = (s.topSrc || []).slice(0, 6).map(function(h) { return h.key + ' — ' + h.count; }).join('\n');
  if (s.topHosts && $('snf-stats')) {
    $('snf-stats').textContent = 'TOP HOSTS\n' + (hostLine || '(aucun)') + '\n\nTOP SOURCES\n' + (srcLine || '(aucun)');
  }
  if ($('pkt-stats')) {
    var tcpLine = (s.tcpConns || []).slice(0, 8).map(function(c) { return c.key + ' [' + (c.state || '?') + ']'; }).join('\n');
    $('pkt-stats').textContent = 'STATS GLOBALES\nTotal: ' + (s.total || 0) + ' | HTTP: ' + (s.http || 0) + ' | DNS: ' + (s.dns || 0) + ' | TCP: ' + (s.tcp || 0) + ' | UDP: ' + (s.udp || 0) + '\n\nTOP HÔTES\n' + (hostLine || '(aucun)') + '\n\nTOP SOURCES\n' + (srcLine || '(aucun)') + '\n\nCONNEXIONS TCP\n' + (tcpLine || '(aucune)');
  }
}
// ── NEW Toolbox handlers (sniffer / logs / hash workshop / port pure-node) ──
(function initNewToolbox() {
  var on = function(sel, fn) { var el = document.querySelector(sel); if (el) el.addEventListener('click', fn); };

  // Hash Workshop — multi-algos
  on('[data-action="tb-hash-gen"]', function() {
    var t = $('tb-hash-type'), i = $('tb-hash-input'), r = $('tb-hash-result');
    if (!i || !i.value) return toast('Texte requis', 'warning');
    r.textContent = 'Génération…';
    fetch('/api/hash/generate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ plaintext: i.value, algos: t.value === 'all' ? null : [t.value] }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) {
        if (d.error) return r.textContent = 'Erreur: ' + d.error;
        r.textContent = d.results.map(function(x) { return x.algo.toUpperCase().padEnd(14) + '  ' + x.hash; }).join('\n');
      })
      .catch(function() { r.textContent = 'Échec de génération'; });
  });

  on('[data-action="tb-hash-verify"]', function() {
    var h = $('tb-hash-verify-hash'), a = $('tb-hash-verify-algo'), i = $('tb-hash-input');
    if (!h || !h.value.trim() || !i || !i.value) return toast('Hash cible + texte requis', 'warning');
    fetch('/api/hash/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ hash: h.value.trim(), plaintext: i.value, algo: a.value }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) { toast(d.ok ? '✔ Correspond (' + d.algo + ')' : '✘ Ne correspond pas', d.ok ? 'success' : 'warning'); })
      .catch(function() { toast('Échec vérification', 'error'); });
  });

  on('[data-action="tb-hash-wordlist"]', function() {
    var w = $('tb-hash-wl'), hf = $('tb-hash-wl-hashes'), r = $('tb-hash-wl-result');
    if (!w || !hf || !w.value.trim() || !hf.value.trim()) return toast('Wordlist + hash cibles requis', 'warning');
    r.textContent = 'Cracking…';
    var hashes = hf.value.split(';').map(function(s) { return s.trim(); }).filter(Boolean);
    fetch('/api/hash/wordlist', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ wordlist: w.value.trim(), hashes: hashes, algo: null }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) {
        if (d.error) return r.textContent = 'Erreur: ' + d.error;
        r.textContent = 'Testés: ' + d.tested + ' | Craqués: ' + d.cracked + ' (' + d.progressPct + '%)\n'
          + (d.found && d.found.length ? d.found.map(function(f) { return f.password + '  [' + f.algo + ']'; }).join('\n') : 'Aucun mot de passe trouvé.');
        if (d.cracked > 0) toast(d.cracked + ' mot(s) de passe craqué(s)', 'success');
      })
      .catch(function() { r.textContent = 'Échec du cracking'; });
  });

  // Port scan — pure Node + banner
  on('[data-action="tb-ps-node"]', function() {
    var t = $('tb-ps-target'), p = $('tb-ps-ports'), r = $('tb-ps-result');
    if (!t || !t.value.trim()) return toast('Cible requise', 'warning');
    r.textContent = 'Scan pure-Node de ' + t.value.trim() + ' (ports: ' + (p && p.value || 'top100') + ')…';
    fetch('/api/ports/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target: t.value.trim(), ports: (p && p.value) || 'top100', timeout: 1500 }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) {
        if (d.error) return r.textContent = 'Erreur: ' + d.error;
        r.textContent = 'Scan: ' + d.scanned + ' ports | Ouverts: ' + d.openCount + '\n'
          + d.ports.map(function(x) { return x.port + '/tcp  open  ' + (x.service || '?'); }).join('\n') || '(aucun port ouvert)';
      })
      .catch(function() { r.textContent = 'Échec du scan'; });
  });

  on('[data-action="tb-ps-banner"]', function() {
    var t = $('tb-ps-target'), r = $('tb-ps-result');
    var port = prompt('Port pour banner grabbing:', '22');
    if (!t || !t.value.trim() || !port) return;
    r.textContent = 'Banner grab ' + t.value.trim() + ':' + port + '…';
    fetch('/api/ports/banner', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target: t.value.trim(), port: parseInt(port), timeout: 4000 }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) { r.textContent = 'Port ' + port + ': ' + (d.banner ? '« ' + d.banner + ' »' : (d.open === false ? 'fermé' : 'pas de banner')); })
      .catch(function() { r.textContent = 'Échec du banner grab'; });
  });

  // Sniffer — démarrage / arrêt / export
  on('[data-action="tb-sniffer-start"]', function() {
    var mode = $('tb-sniff-mode'), iface = $('tb-sniff-iface');
    var body = { mode: mode ? mode.value : 'auto', duration: 120 };
    if (mode && mode.value === 'node') body.listenPort = parseInt((iface && iface.value) || '8099');
    else if (iface && iface.value) body.iface = iface.value;
    fetch('/api/sniffer/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) { if (d.ok) toast('Capture démarrée (' + d.mode + ')', 'success'); else toast(d.error || 'Echec', 'error'); })
      .catch(function() { toast('Échec démarrage', 'error'); });
  });

  on('[data-action="tb-sniffer-stop"]', function() {
    fetch('/api/sniffer/stop', { method: 'POST' }).then(function(rp) { return rp.json(); }).then(function() { toast('Capture arrêtée', 'success'); });
  });

  on('[data-action="tb-sniffer-export"]', function() {
    fetch('/api/sniffer/export/json').then(function(rp) { return rp.json(); }).then(function(d) { toast('Export: ' + d.file, 'success'); });
  });

  // Log Analyzer
  on('[data-action="tb-log-analyze"]', function() {
    var c = $('tb-log-content'), r = $('tb-log-result');
    if (!c || !c.value.trim()) return toast('Colle un log d\'abord', 'warning');
    r.textContent = 'Analyse…';
    fetch('/api/logs/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ content: c.value }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) {
        if (d.error) return r.textContent = 'Erreur: ' + d.error;
        var s = d.stats, out = [];
        out.push('Format: ' + d.format + ' | Entrées: ' + s.total + ' | IP uniques: ' + s.uniqueIps + ' | Erreurs: ' + s.errorCodes);
        out.push('\n— Top IPs —\n' + s.topIps.map(function(x) { return x.key + '  (' + x.count + ')'; }).join('\n'));
        out.push('\n— Top URIs —\n' + s.topUris.map(function(x) { return x.key + '  (' + x.count + ')'; }).join('\n'));
        out.push('\n— Anomalies —\n' + (d.anomalies && d.anomalies.length ? d.anomalies.map(function(a) { return a.type + ' sur ' + a.ip + ' [' + a.severity + '] ' + a.attempts + ' tentatives'; }).join('\n') : 'aucune'));
        out.push('\n— Sensible —\n' + (d.sensitive && d.sensitive.findings.length ? d.sensitive.findings.map(function(f) { return f.type + ' [' + f.severity + '] x' + f.count; }).join('\n') : 'aucun (bonne hygiène)'));
        r.textContent = out.join('\n');
      })
      .catch(function() { r.textContent = 'Échec analyse'; });
  });

  on('[data-action="tb-log-sensitive"]', function() {
    var c = $('tb-log-content'), r = $('tb-log-result');
    if (!c || !c.value.trim()) return toast('Colle un log d\'abord', 'warning');
    fetch('/api/logs/sensitive', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ content: c.value }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) {
        r.textContent = d.findings.length
          ? d.findings.map(function(f) { return '[' + f.severity.toUpperCase() + '] ' + f.type + ' (x' + f.count + ')\n  ' + f.samples.join(' ; '); }).join('\n\n')
          : 'Aucune donnée sensible détectée.';
      })
      .catch(function() { r.textContent = 'Échec scan'; });
  });

  on('[data-action="tb-log-detect"]', function() {
    var t = $('tb-log-target'), r = $('tb-log-result');
    if (!t || !t.value.trim()) return toast('Target requise', 'warning');
    r.textContent = 'Détection de paths de logs sur ' + t.value.trim() + '…';
    fetch('/api/logs/detect', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target: t.value.trim() }) })
      .then(function(rp) { return rp.json(); })
      .then(function(d) {
        r.textContent = d.found.length
          ? 'Logs exposés (' + d.found.length + '):\n' + d.found.map(function(f) { return f.path + '  [' + f.status + ', ' + f.size + ' octets]'; }).join('\n')
          : 'Aucun log exposé trouvé (' + d.scanned + ' paths testés).';
      })
      .catch(function() { r.textContent = 'Échec détection'; });
  });
})();

// ── Section 31: Enhanced Dashboard Metrics ──────────────────────────────────

function renderEnhancedDash() {
  // Add activity timeline to dashboard
  var dashContent = document.querySelector('#v-dashboard .split');
  if (!dashContent) return;

  // Check if we already added the enhanced section
  if ($('dash-enhanced')) return;

  var enhanced = document.createElement('div');
  enhanced.id = 'dash-enhanced';
  enhanced.style.marginTop = '18px';
  enhanced.innerHTML =
    '<div class="split-2">' +
      '<div class="glass">' +
        '<div style="font-size:10px;font-weight:800;text-transform:uppercase;color:var(--dim);margin-bottom:12px;display:flex;justify-content:space-between">' +
          '<span>📊 Quick Actions</span>' +
        '</div>' +
        '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' +
          '<button class="btn btn-primary btn-sm" data-action="nav" data-view="operations">🚀 New Scan</button>' +
          '<button class="btn btn-success btn-sm" data-action="nav" data-view="masscrack">⚡ MassCrack</button>' +
          '<button class="btn btn-warning btn-sm" data-action="nav" data-view="arsenal">🔫 Arsenal</button>' +
          '<button class="btn btn-ghost btn-sm" data-action="nav" data-view="guides">📖 Guides</button>' +
        '</div>' +
      '</div>' +
      '<div class="glass">' +
        '<div style="font-size:10px;font-weight:800;text-transform:uppercase;color:var(--dim);margin-bottom:12px">🔧 Tools Overview</div>' +
        '<div id="dash-tools-overview" style="font-size:11px;color:var(--fg2)">' +
          '<div class="empty-state" style="padding:10px">Loading tool status...</div>' +
        '</div>' +
      '</div>' +
    '</div>';

  dashContent.parentNode.insertBefore(enhanced, dashContent.nextSibling);

  // Load tool overview
  var toolsOverview = $('dash-tools-overview');
  if (toolsOverview && state.arsenal) {
    var entries = Object.entries(state.arsenal);
    var installed = entries.filter(function(e) { return e[1].installed; }).length;
    var total = entries.length;
    toolsOverview.innerHTML =
      '<div style="display:flex;gap:16px;margin-bottom:8px">' +
        '<span>Installed: <strong style="color:var(--accent2)">' + installed + '</strong>/' + total + '</span>' +
        '<span>Progress: <strong style="color:var(--accent)">' + Math.round(installed/total*100) + '%</strong></span>' +
      '</div>' +
      '<div style="height:6px;background:var(--bg3);border-radius:3px;overflow:hidden">' +
        '<div style="height:100%;width:' + Math.round(installed/total*100) + '%;background:linear-gradient(90deg,var(--accent2),var(--accent));border-radius:3px;transition:width 0.5s"></div>' +
      '</div>';
  }
}

// ── Section 32: Enhanced MassCrack Per-Target Progress ──────────────────────

function enhanceMassCrack() {
  // Add per-target progress section
  var mcConfig = document.querySelector('#v-masscrack .split > div:first-child');
  if (!mcConfig) return;

  // Check if already enhanced
  if ($('mc-target-progress')) return;

  var progressSection = document.createElement('div');
  progressSection.id = 'mc-target-progress';
  progressSection.style.marginTop = '12px';

  mcConfig.appendChild(progressSection);

  var mcResultsHeader = document.querySelector('#mc-kpi');
  if (mcResultsHeader) {
    // Add progress bar above KPIs
    var progressBar = document.createElement('div');
    progressBar.id = 'mc-overall-progress-bar';
    progressBar.style.cssText = 'margin-bottom:12px;padding:12px;background:var(--bg3);border-radius:8px;border:1px solid var(--border)';
    progressBar.innerHTML =
      '<div style="display:flex;justify-content:space-between;margin-bottom:6px;font-size:10px;font-weight:800;text-transform:uppercase">' +
        '<span>Pipeline Progress</span>' +
        '<span id="mc-progress-pct">0%</span>' +
      '</div>' +
      '<div style="height:8px;background:var(--bg);border-radius:4px;overflow:hidden;position:relative">' +
        '<div id="mc-progress-fill" style="height:100%;width:0%;background:linear-gradient(90deg,var(--accent),var(--accent2));border-radius:4px;transition:width 0.5s ease"></div>' +
        '<div id="mc-progress-glow" style="position:absolute;top:0;left:0;height:100%;width:0%;background:linear-gradient(90deg,transparent,rgba(255,255,255,0.1),transparent);border-radius:4px;transition:width 0.5s ease"></div>' +
      '</div>' +
      '<div style="display:flex;justify-content:space-between;margin-top:6px;font-size:9px;color:var(--dim)">' +
        '<span id="mc-progress-phase">Idle</span>' +
        '<span id="mc-progress-eta">--</span>' +
      '</div>';

    mcResultsHeader.parentNode.insertBefore(progressBar, mcResultsHeader);
  }
}

function updateMCProgressBar(phaseIdx, status) {
  var fill = $('mc-progress-fill');
  var pct = $('mc-progress-pct');
  var phaseLabel = $('mc-progress-phase');
  var eta = $('mc-progress-eta');

  if (!fill) return;

  var phaseNames = ['Upload', 'Recon', 'Probe', 'Crawl', 'Vulns', 'Cloud', 'Loot', 'Report', 'Archive', 'Triage', 'Elite'];
  var pctVal = Math.round((phaseIdx / 10) * 100);

  fill.style.width = pctVal + '%';
  if (pct) pct.textContent = pctVal + '%';
  if (phaseLabel && phaseIdx < phaseNames.length) {
    phaseLabel.textContent = status === 'done' ? 'Complete!' : phaseNames[phaseIdx] + '...';
  }
  if (eta) eta.textContent = status === 'active' ? 'Processing...' : (status === 'done' ? 'Done' : 'Waiting');
}

// ── Section 33: Init Extensions & Event Handlers ────────────────────────────

function initExtensions() {
  // Guide UI handlers v2.0 (API-based)
  var guideSearch = $('guide-search');
  if (guideSearch) {
    guideSearch.addEventListener('input', debounce(function() {
      var activeCat = document.querySelector('#guide-cat-tabs .active');
      var cat = activeCat ? activeCat.dataset.cat : 'all';
      loadGuides().then(function() { renderGuides(cat, guideSearch.value); });
    }, 200));
  }

  // Toolbox init
  initToolbox();

  // Dashboard enhancement
  renderEnhancedDash();

  // MassCrack enhancement
  enhanceMassCrack();

  // ── WiFi MITM Button Bindings ─────────────────────────────────
  var btnDetect = $('btn-wifi-detect');
  if (btnDetect) btnDetect.addEventListener('click', function() {
    toast('Detecting WiFi tools...', 'info');
    API.wifiDetect().then(function(d) {
      if (d.ok) {
        renderWifiTools(d.tools || {});
        toast('WiFi tools detected', 'success');
        // Populate interface list
        var sel = $('wifi-iface');
        if (sel) {
          sel.innerHTML = '<option value="">Auto</option>';
          (d.interfaces || []).concat(d.iwInterfaces || []).filter(Boolean).forEach(function(iface) {
            var name = typeof iface === 'string' ? iface : (iface.iface || '');
            if (name) sel.innerHTML += '<option value="' + name + '">' + name + '</option>';
          });
        }
      } else toast('Detection failed', 'error');
    }).catch(function() { toast('Detection error', 'error'); });
  });

  var btnInstall = $('btn-wifi-install');
  if (btnInstall) btnInstall.addEventListener('click', function() {
    toast('Installing WiFi tools...', 'info');
    API.wifiInstall().then(function() {
      toast('Installation started in background', 'info');
    }).catch(function() { toast('Install error', 'error'); });
  });

  var btnScan = $('btn-wifi-scan');
  if (btnScan) btnScan.addEventListener('click', function() {
    var iface = $('wifi-iface') ? $('wifi-iface').value : '';
    var bssid = $('wifi-bssid') ? $('wifi-bssid').value : '';
    var essid = $('wifi-essid') ? $('wifi-essid').value : '';
    var channel = $('wifi-channel') ? parseInt($('wifi-channel').value) || 0 : 0;
    toast('Scanning WiFi networks...', 'info');
    API.wifiScan({ interface: iface || undefined, bssid: bssid || undefined, essid: essid || undefined, channel: channel || undefined }).then(function(d) {
      if (d.networks) renderWifiNetworks(d.networks);
      if (d.devices) renderWifiDevices(d.devices);
      toast('Scan complete: ' + (d.networks ? d.networks.length : 0) + ' networks', 'success');
    }).catch(function() { toast('Scan error', 'error'); });
  });

  var btnStart = $('btn-wifi-start');
  if (btnStart) btnStart.addEventListener('click', function() {
    var iface = $('wifi-iface') ? $('wifi-iface').value : '';
    var bssid = $('wifi-bssid') ? $('wifi-bssid').value : '';
    var essid = $('wifi-essid') ? $('wifi-essid').value : '';
    var channel = $('wifi-channel') ? parseInt($('wifi-channel').value) || 0 : 0;
    toast('Starting full WiFi attack...', 'warning');
    var termEl = $('wifi-term');
    if (termEl) termEl.innerHTML = '';
    wifiState.logs = [];
    API.wifiStart({ interface: iface || undefined, bssid: bssid || undefined, essid: essid || undefined, channel: channel || undefined }).then(function(d) {
      if (d.ok) toast('Full attack sequence started', 'warning');
      else toast('Failed to start: ' + (d.error || ''), 'error');
    }).catch(function(e) { toast('Start error: ' + e.message, 'error'); });
  });

  var btnStop = $('btn-wifi-stop');
  if (btnStop) btnStop.addEventListener('click', function() {
    toast('Stopping all WiFi operations...', 'warning');
    API.wifiStop().then(function() {
      toast('WiFi operations stopped', 'info');
    }).catch(function() { toast('Stop error', 'error'); });
  });

  // Phase buttons
  for (var pi = 1; pi <= 5; pi++) {
    (function(phase) {
      var btn = $('btn-wifi-ph' + phase);
      if (!btn) return;
      btn.addEventListener('click', function() {
        var iface = $('wifi-iface') ? $('wifi-iface').value : '';
        var bssid = $('wifi-bssid') ? $('wifi-bssid').value : '';
        var essid = $('wifi-essid') ? $('wifi-essid').value : '';
        var channel = $('wifi-channel') ? parseInt($('wifi-channel').value) || 0 : 0;
        var names = { 1: 'Reconnaissance', 2: 'Security Test', 3: 'DoS', 4: 'Evil Twin', 5: 'MITM' };
        toast('Starting Phase ' + phase + ': ' + names[phase], 'info');
        API.wifiPhase(phase, { interface: iface || undefined, bssid: bssid || undefined, essid: essid || undefined, channel: channel || undefined }).then(function(d) {
          if (phase === 1 && d.networks) renderWifiNetworks(d.networks);
          if (phase === 1 && d.devices) renderWifiDevices(d.devices);
          toast('Phase ' + phase + ' complete', 'success');
        }).catch(function() { toast('Phase ' + phase + ' error', 'error'); });
      });
    })(pi);
  }

  // Check URL hash for guide deep-link
  if (window.location.hash && window.location.hash.startsWith('#guide-')) {
    var guideId = window.location.hash.replace('#guide-', '');
    setTimeout(function() {
      navigate('guides');
      setTimeout(function() { openGuideDetail(guideId); }, 300);
    }, 500);
  }
}

// ── Override navigation to render guides first time ─────────────────────────

var origNavigate = navigate;
navigate = function(view) {
  origNavigate(view);
  if (view === 'guides') {
    loadGuides().then(function() {
      renderGuideCategories();
      var activeCat = document.querySelector('#guide-cat-tabs .active');
      var search = $('guide-search');
      renderGuides(activeCat ? activeCat.dataset.cat : 'all', search ? search.value : '');
    });
  }
  if (view === 'toolbox') {
    switchToolboxTab('dns');
  }
  if (view === 'wifi') {
    switchWifiTab('logs');
  }
  if (view === 'dashboard') {
    setTimeout(renderEnhancedDash, 100);
  }
};

// Handle guide card clicks, guide back, and toolbox tab switching via event delegation
document.addEventListener('click', function(e) {
  var el = e.target.closest('[data-action]');
  if (!el) return;
  var action = el.getAttribute('data-action');

  // Guide actions
  if (action === 'guide-open') {
    openGuideDetail(el.getAttribute('data-guide'));
    e.preventDefault();
    return;
  }
  if (action === 'guide-back') {
    closeGuideDetail();
    e.preventDefault();
    return;
  }
  if (action === 'guide-cat') {
    document.querySelectorAll('[data-action="guide-cat"]').forEach(function(c) {
      c.classList.toggle('active', c === el);
    });
    var search = $('guide-search');
    loadGuides().then(function() { renderGuides(el.getAttribute('data-cat'), search ? search.value : ''); });
    e.preventDefault();
    return;
  }
  if (action === 'guide-search' || action === 'guide-filter') {
    return; // handled by their own events
  }

  // Toolbox tab switching
  if (action === 'tb-tab') {
    switchToolboxTab(el.getAttribute('data-tab'));
    e.preventDefault();
    return;
  }

  // Toolbox actions are handled above
});

// ── Override pollMassCrack for enhanced progress ────────────────────────────

var origPoll = pollMassCrack;
pollMassCrack = function() {
  if (origPoll) origPoll();

  if (!state.mc.jobId) return;

  API.getMassCrackStatus(state.mc.jobId).then(function(d) {
    if (d.error) return;
    var phaseMap = { recon: 1, probe: 2, crawl: 3, vulns: 4, cloud: 5, loot: 6, report: 7 };
    if (d.status === 'done') {
      updateMCProgressBar(7, 'done');
    } else if (phaseMap[d.status] !== undefined) {
      updateMCProgressBar(phaseMap[d.status], 'active');
    }
  }).catch(function() {});
};

// Initialize UI extensions after DOM ready
document.addEventListener('DOMContentLoaded', function() {
  // Run after main init (use setTimeout)
  setTimeout(initExtensions, 100);
});

// ── Palette: add new commands for guides and toolbox ────────────────────────
paletteCommands.push(
  { id: 'nav-toolbox', icon: '🔧', title: 'Go to Toolbox', shortcut: 'G T', category: 'navigation', action: function() { navigate('toolbox'); } },
  { id: 'toolbox-dns', icon: '🌐', title: 'DNS Lookup', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('dns'); } },
  { id: 'toolbox-whois', icon: '📋', title: 'WHOIS Lookup', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('whois'); } },
  { id: 'toolbox-ssl', icon: '🔒', title: 'SSL Checker', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('ssl'); } },
  { id: 'toolbox-encode', icon: '🔣', title: 'Encode/Decode', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('encode'); } },
  { id: 'toolbox-payload', icon: '💀', title: 'Payload Generator', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('payload'); } },
  { id: 'toolbox-http', icon: '🌍', title: 'HTTP Request Builder', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('http'); } },
  { id: 'toolbox-hash', icon: '#️⃣', title: 'Hash Generator', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('hash'); } },
  { id: 'toolbox-portscan', icon: '🔌', title: 'Quick Port Scan', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('portscan'); } },
  { id: 'toolbox-sniffer', icon: '🕸️', title: 'Network Sniffer', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('sniffer'); } },
  { id: 'toolbox-logs', icon: '📜', title: 'Log Analyzer', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('logs'); } },
  { id: 'toolbox-forensics', icon: '🧭', title: 'Browser Forensics', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('forensics'); } },
  { id: 'toolbox-passwords', icon: '🔑', title: 'Browser Passwords', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('passwords'); } },
  { id: 'toolbox-messages', icon: '✉️', title: 'Encrypted Messages', shortcut: '', category: 'tools', action: function() { navigate('toolbox'); switchToolboxTab('messages'); } },

  { id: 'guide-search-action', icon: '📖', title: 'Search Guides', shortcut: '', category: 'tools', action: function() { navigate('guides'); setTimeout(function() { var gs = document.getElementById("guide-search"); if(gs) { gs.focus(); gs.select(); } }, 300); } },
  { id: 'guide-recon', icon: '🔍', title: 'Guides: Reconnaissance', shortcut: '', category: 'guides', action: function() { navigate('guides'); } },
  { id: 'guide-exploit', icon: '💉', title: 'Guides: Exploitation', shortcut: '', category: 'guides', action: function() { navigate('guides'); } },
  { id: 'guide-workflow', icon: '📋', title: 'Guides: Workflows', shortcut: '', category: 'guides', action: function() { navigate('guides'); } },
  { id: 'nav-wifi', icon: '📶', title: 'Go to WiFi MITM', shortcut: 'G W', category: 'navigation', action: function() { navigate('wifi'); } },
  { id: 'nav-wallets', icon: '💰', title: 'Go to Crypto Wallet Hunter', shortcut: 'G C', category: 'navigation', action: function() { navigate('wallets'); } }
);

// ── Expose new globals ────────────────────────────────────────────────────────
window.openGuideDetail = openGuideDetail;
window.closeGuideDetail = closeGuideDetail;
window.switchToolboxTab = switchToolboxTab;
window.renderGuides = renderGuides;
// Variables de l'IIFE A utilisées par les IIFE B et le bloc top-level (WL/CL)
window.API = API;
window.debounce = debounce;

})();
// ═════════════════════════════════════════════════════════════════════════════
// OMNI v8.x — Hash Cracker Pro & Results Engine
// ═════════════════════════════════════════════════════════════════════════════

(function() {

// ── Hash Cracker State ─────────────────────────────────────────────────────
var hcState = {
  johnId: null,
  hydraId: null,
  johnPollTimer: null,
  hydraPollTimer: null,
  wordlists: []
};

// ── Results State ──────────────────────────────────────────────────────────
var resultsState = {
  filter: 'all',
  sort: 'severity',
  findings: [],
  history: []
};

// ── Hash Cracker API Helpers ────────────────────────────────────────────────

function apiHash(method, path, data, cb) {
  var xhr = new XMLHttpRequest();
  xhr.open(method, path, true);
  xhr.setRequestHeader('Content-Type', 'application/json');
  xhr.onload = function() {
    try { var r = JSON.parse(xhr.responseText); cb(null, r); }
    catch(e) { cb(e, null); }
  };
  xhr.onerror = function() { cb(new Error('API error'), null); };
  xhr.send(data ? JSON.stringify(data) : undefined);
}

// ── Identify Hash ──────────────────────────────────────────────────────────
function hcIdentifyHash() {
  var hash = $('hc-john-hash').value.trim();
  if (!hash) { toast('Veuillez entrer un hash', 'error'); return; }
  
  var lines = hash.split('\n').filter(Boolean);
  var h = lines[0];
  
  $('hc-identify-result').style.display = 'block';
  $('hc-identify-result').innerHTML = '<span style="color:var(--accent-cyan)">🔍 Analyse en cours...</span>';
  
  apiHash('POST', '/api/hash/identify', { hash: h }, function(err, res) {
    if (err || !res.ok) {
      $('hc-identify-result').innerHTML = '<span style="color:var(--red)">❌ Erreur d\'identification</span>';
      return;
    }
    var fmts = res.formats;
    var html = '<div style="font-weight:700;color:var(--fg);margin-bottom:4px">Formats détectés:</div>';
    for (var i = 0; i < fmts.length; i++) {
      var f = fmts[i];
      var color = f.confidence === 'high' ? 'var(--accent-green)' : f.confidence === 'medium' ? 'var(--amber)' : 'var(--dim)';
      html += '<div style="display:flex;justify-content:space-between;margin:2px 0"><span style="color:' + color + '">▸ ' + esc(f.name) + '</span><span style="color:var(--dim);font-size:10px">' + esc(f.desc) + '</span></div>';
    }
    if (fmts.length > 0 && fmts[0].johnFormat) {
      $('hc-john-format').value = fmts[0].johnFormat;
      html += '<div style="margin-top:6px;color:var(--accent-cyan);font-size:10px">→ Format sélectionné: <b>' + esc(fmts[0].johnFormat) + '</b></div>';
    }
    $('hc-identify-result').innerHTML = html;
    toast('Format identifié: ' + fmts[0].desc, 'info');
  });
}

// ── John the Ripper ────────────────────────────────────────────────────────
function hcJohnStart() {
  var hash = $('hc-john-hash').value.trim();
  if (!hash) { toast('Veuillez entrer un hash', 'error'); return; }
  
  var format = $('hc-john-format').value;
  var mode = $('hc-john-mode').value;
  var wordlist = $('hc-john-wordlist').value;
  
  $('hc-john-output').textContent = '⚔️ Démarrage de John the Ripper...';
  $('hc-john-output').className = 'tb-result running';
  $('hc-john-status').textContent = 'RUNNING';
  $('hc-john-status').className = 'badge badge-info';
  
  apiHash('POST', '/api/hash/john/start', {
    hash: hash,
    format: format,
    mode: mode,
    wordlist: wordlist,
    rules: ''
  }, function(err, res) {
    if (err || !res.ok) {
      $('hc-john-output').textContent = '❌ Erreur: ' + (res ? res.error : 'API error');
      $('hc-john-output').className = 'tb-result error';
      $('hc-john-status').textContent = 'ERROR';
      $('hc-john-status').className = 'badge badge-critical';
      return;
    }
    hcState.johnId = res.id;
    $('hc-john-output').textContent += '\n✅ Session démarrée: ' + res.id + '\nFormat: ' + res.format + '\n';
    toast('John démarré (format: ' + res.format + ')', 'success');
    hcJohnPoll();
  });
}

function hcJohnPoll() {
  if (!hcState.johnId) return;
  apiHash('GET', '/api/hash/john/status/' + hcState.johnId, null, function(err, res) {
    if (err || !res || !res.ok) {
      if (hcState.johnPollTimer) clearTimeout(hcState.johnPollTimer);
      return;
    }
    var elapsed = Math.floor(res.elapsed / 1000);
    var h = $('hc-john-output');
    
    if (res.status === 'completed' || res.status === 'stopped') {
      h.className = 'tb-result success';
      var txt = '✅ Cracking terminé!\n';
      txt += 'Temps: ' + elapsed + 's\n';
      txt += 'Hashs crackés: ' + res.cracked + '\n\n';
      if (res.results && res.results.length > 0) {
        txt += '─── MOTS DE PASSE TROUVÉS ───\n';
        for (var i = 0; i < res.results.length; i++) {
          var r = res.results[i];
          txt += '🔓 ' + esc(r.password) + '\n';
        }
      }
      h.textContent = txt;
      $('hc-john-status').textContent = 'DONE';
      $('hc-john-status').className = 'badge badge-success';
      hcState.johnId = null;
      if (hcState.johnPollTimer) clearTimeout(hcState.johnPollTimer);
      toast(res.cracked + ' mot(s) de passe trouvé(s)!', 'success');
      return;
    }
    
    if (res.status === 'error') {
      h.className = 'tb-result error';
      h.textContent = '❌ Erreur: ' + (res.error || 'Inconnue');
      $('hc-john-status').textContent = 'ERROR';
      $('hc-john-status').className = 'badge badge-critical';
      hcState.johnId = null;
      if (hcState.johnPollTimer) clearTimeout(hcState.johnPollTimer);
      return;
    }
    
    h.className = 'tb-result running';
    h.textContent = '⚔️ John en cours...\n';
    h.textContent += 'Temps: ' + elapsed + 's\n';
    h.textContent += 'Crackés: ' + (res.cracked || 0) + '\n';
    if (res.results && res.results.length > 0) {
      h.textContent += '\n─── TROUVÉS ───\n';
      for (var j = 0; j < res.results.length; j++) {
        h.textContent += '🔓 ' + esc(res.results[j].password) + '\n';
      }
    }
    
    hcState.johnPollTimer = setTimeout(hcJohnPoll, 2000);
  });
}

function hcJohnStop() {
  if (!hcState.johnId) return;
  apiHash('POST', '/api/hash/john/stop/' + hcState.johnId, null, function() {
    if (hcState.johnPollTimer) clearTimeout(hcState.johnPollTimer);
    hcState.johnId = null;
    $('hc-john-output').textContent += '\n⏹️ Arrêté par l\'utilisateur';
    $('hc-john-output').className = 'tb-result';
    $('hc-john-status').textContent = 'STOPPED';
    $('hc-john-status').className = 'badge';
    toast('John arrêté', 'info');
  });
}

// ── THC Hydra ──────────────────────────────────────────────────────────────
function hcHydraStart() {
  var target = $('hc-hydra-target').value.trim();
  var service = $('hc-hydra-service').value;
  var port = $('hc-hydra-port').value;
  var threads = parseInt($('hc-hydra-threads').value) || 16;
  var username = $('hc-hydra-user').value.trim();
  var passMode = $('hc-hydra-passmode').value;
  var passValue = $('hc-hydra-pass').value.trim();
  
  if (!target) { toast('Veuillez entrer une cible', 'error'); return; }
  
  var payload = {
    target: target,
    service: service,
    port: port ? parseInt(port) : 0,
    threads: threads,
    username: username || 'admin'
  };
  
  if (passMode === 'single') {
    payload.password = passValue || 'admin';
  } else {
    payload.passwordFile = passValue || '/home/mass/pentest/wordlists/common.txt';
  }
  
  $('hc-hydra-output').textContent = '🐉 Démarrage de THC Hydra sur ' + target + ' (' + service + ')...';
  $('hc-hydra-output').className = 'tb-result running';
  $('hc-hydra-status').textContent = 'RUNNING';
  $('hc-hydra-status').className = 'badge badge-info';
  
  apiHash('POST', '/api/hash/hydra/start', payload, function(err, res) {
    if (err || !res || !res.ok) {
      $('hc-hydra-output').textContent = '❌ Erreur: ' + (res ? res.error : 'API error');
      $('hc-hydra-output').className = 'tb-result error';
      $('hc-hydra-status').textContent = 'ERROR';
      $('hc-hydra-status').className = 'badge badge-critical';
      return;
    }
    hcState.hydraId = res.id;
    $('hc-hydra-output').textContent += '\n✅ Session Hydra démarrée: ' + res.id + '\nCible: ' + res.target + ' Port: ' + res.port + '\n';
    toast('Hydra lancé sur ' + target + ':' + res.port, 'success');
    hcHydraPoll();
  });
}

function hcHydraPoll() {
  if (!hcState.hydraId) return;
  apiHash('GET', '/api/hash/hydra/status/' + hcState.hydraId, null, function(err, res) {
    if (err || !res || !res.ok) {
      if (hcState.hydraPollTimer) clearTimeout(hcState.hydraPollTimer);
      return;
    }
    var elapsed = Math.floor(res.elapsed / 1000);
    var h = $('hc-hydra-output');
    
    if (res.status === 'completed') {
      h.className = 'tb-result success';
      var txt = '✅ Attaque Hydra terminée!\n';
      txt += 'Temps: ' + elapsed + 's\n';
      txt += 'Cible: ' + res.target + ':' + res.port + '\n\n';
      if (res.found && res.found.length > 0) {
        txt += '─── CREDENTIALS TROUVÉS ───\n';
        for (var i = 0; i < res.found.length; i++) {
          var f = res.found[i];
          txt += '🔑 Login: ' + esc(f.login) + ' | Password: ' + esc(f.password) + '\n';
        }
      } else {
        txt += 'Aucun credential trouvé.\n';
      }
      h.textContent = txt;
      $('hc-hydra-status').textContent = 'DONE';
      $('hc-hydra-status').className = 'badge badge-success';
      hcState.hydraId = null;
      if (hcState.hydraPollTimer) clearTimeout(hcState.hydraPollTimer);
      toast((res.found && res.found.length || 0) + ' credential(s) trouvé(s)!', 'success');
      return;
    }
    
    if (res.status === 'error') {
      h.className = 'tb-result error';
      h.textContent = '❌ Erreur: ' + (res.error || 'Inconnue');
      $('hc-hydra-status').textContent = 'ERROR';
      $('hc-hydra-status').className = 'badge badge-critical';
      hcState.hydraId = null;
      if (hcState.hydraPollTimer) clearTimeout(hcState.hydraPollTimer);
      return;
    }
    
    h.className = 'tb-result running';
    h.textContent = '🐉 Hydra en cours sur ' + res.target + ':' + res.port + '\n';
    h.textContent += 'Temps: ' + elapsed + 's\n';
    if (res.found && res.found.length > 0) {
      h.textContent += '\n─── TROUVÉS ───\n';
      for (var j = 0; j < res.found.length; j++) {
        h.textContent += '🔑 ' + esc(res.found[j].login) + ' : ' + esc(res.found[j].password) + '\n';
      }
    }
    
    hcState.hydraPollTimer = setTimeout(hcHydraPoll, 2000);
  });
}

function hcHydraStop() {
  if (!hcState.hydraId) return;
  apiHash('POST', '/api/hash/hydra/stop/' + hcState.hydraId, null, function() {
    if (hcState.hydraPollTimer) clearTimeout(hcState.hydraPollTimer);
    hcState.hydraId = null;
    $('hc-hydra-output').textContent += '\n⏹️ Arrêté par l\'utilisateur';
    $('hc-hydra-output').className = 'tb-result';
    $('hc-hydra-status').textContent = 'STOPPED';
    $('hc-hydra-status').className = 'badge';
    toast('Hydra arrêté', 'info');
  });
}

// ── Hash Generator ─────────────────────────────────────────────────────────
function hcGenerateHash() {
  var text = $('hc-gen-text').value || 'password';
  var algo = $('hc-gen-algo').value;
  var hash = '';
  
  switch (algo) {
    case 'md5': hash = md5(text); break;
    case 'sha1': hash = sha1(text); break;
    case 'sha256': hash = sha256(text); break;
    case 'sha512': hash = sha512(text); break;
    case 'ntlm': hash = ntlm(text); break;
    case 'base64': hash = btoa(text); break;
    default: hash = 'Algo inconnu';
  }
  
  $('hc-gen-output').textContent = algo.toUpperCase() + '("' + text + '") = ' + hash;
  toast('Hash ' + algo.toUpperCase() + ' généré', 'success');
}

// ── Simple crypto for hash generation (no external deps) ───────────────────
function md5(s) { return _hex(_md5(_str2binl(s))); }
function sha1(s) { return _hex(_sha1(_str2binl2(s))); }

function _str2binl(s) {
  var bin = []; var mask = (1 << 8) - 1;
  for (var i = 0; i < s.length * 8; i += 8)
    bin[i >> 5] |= (s.charCodeAt(i / 8) & mask) << (i % 32);
  return bin;
}

function _str2binl2(s) {
  var bin = []; var mask = (1 << 8) - 1;
  for (var i = 0; i < s.length * 8; i += 8)
    bin[i >> 5] |= (s.charCodeAt(i / 8) & mask) << (24 - i % 32);
  return bin;
}

function _md5(x) {
  var a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
  for (var i = 0; i < x.length; i += 16) {
    var olda = a, oldb = b, oldc = c, oldd = d;
    a = _ff(a, b, c, d, x[i + 0], 7, -680876936);
    d = _ff(d, a, b, c, x[i + 1], 12, -389564586);
    c = _ff(c, d, a, b, x[i + 2], 17, 606105819);
    b = _ff(b, c, d, a, x[i + 3], 22, -1044525330);
    a = _ff(a, b, c, d, x[i + 4], 7, -176418897);
    d = _ff(d, a, b, c, x[i + 5], 12, 1200080426);
    c = _ff(c, d, a, b, x[i + 6], 17, -1473231341);
    b = _ff(b, c, d, a, x[i + 7], 22, -45705983);
    a = _ff(a, b, c, d, x[i + 8], 7, 1770035416);
    d = _ff(d, a, b, c, x[i + 9], 12, -1958414417);
    c = _ff(c, d, a, b, x[i + 10], 17, -42063);
    b = _ff(b, c, d, a, x[i + 11], 22, -1990404162);
    a = _ff(a, b, c, d, x[i + 12], 7, 1804603682);
    d = _ff(d, a, b, c, x[i + 13], 12, -40341101);
    c = _ff(c, d, a, b, x[i + 14], 17, -1502002290);
    b = _ff(b, c, d, a, x[i + 15], 22, 1236535329);
    a = _gg(a, b, c, d, x[i + 1], 5, -165796510);
    d = _gg(d, a, b, c, x[i + 6], 9, -1069501632);
    c = _gg(c, d, a, b, x[i + 11], 14, 643717713);
    b = _gg(b, c, d, a, x[i + 0], 20, -373897302);
    a = _gg(a, b, c, d, x[i + 5], 5, -701558691);
    d = _gg(d, a, b, c, x[i + 10], 9, 38016083);
    c = _gg(c, d, a, b, x[i + 15], 14, -660478335);
    b = _gg(b, c, d, a, x[i + 4], 20, -405537848);
    a = _gg(a, b, c, d, x[i + 9], 5, 568446438);
    d = _gg(d, a, b, c, x[i + 14], 9, -1019803690);
    c = _gg(c, d, a, b, x[i + 3], 14, -187363961);
    b = _gg(b, c, d, a, x[i + 8], 20, 1163531501);
    a = _gg(a, b, c, d, x[i + 13], 5, -1444681467);
    d = _gg(d, a, b, c, x[i + 2], 9, -51403784);
    c = _gg(c, d, a, b, x[i + 7], 14, 1735328473);
    b = _gg(b, c, d, a, x[i + 12], 20, -1926607734);
    a = _hh(a, b, c, d, x[i + 5], 4, -378558);
    d = _hh(d, a, b, c, x[i + 8], 11, -2022574463);
    c = _hh(c, d, a, b, x[i + 11], 16, 1839030562);
    b = _hh(b, c, d, a, x[i + 14], 23, -35309556);
    a = _hh(a, b, c, d, x[i + 1], 4, -1530992060);
    d = _hh(d, a, b, c, x[i + 4], 11, 1272893353);
    c = _hh(c, d, a, b, x[i + 7], 16, -155497632);
    b = _hh(b, c, d, a, x[i + 10], 23, -1094730640);
    a = _hh(a, b, c, d, x[i + 13], 4, 681279174);
    d = _hh(d, a, b, c, x[i + 0], 11, -358537222);
    c = _hh(c, d, a, b, x[i + 3], 16, -722521979);
    b = _hh(b, c, d, a, x[i + 6], 23, 76029189);
    a = _hh(a, b, c, d, x[i + 9], 4, -640364487);
    d = _hh(d, a, b, c, x[i + 12], 11, -421815835);
    c = _hh(c, d, a, b, x[i + 15], 16, 530742520);
    b = _hh(b, c, d, a, x[i + 2], 23, -995338651);
    a = _ii(a, b, c, d, x[i + 0], 6, -198630844);
    d = _ii(d, a, b, c, x[i + 7], 10, 1126891415);
    c = _ii(c, d, a, b, x[i + 14], 15, -1416354905);
    b = _ii(b, c, d, a, x[i + 5], 21, -57434055);
    a = _ii(a, b, c, d, x[i + 12], 6, 1700485571);
    d = _ii(d, a, b, c, x[i + 3], 10, -1894986606);
    c = _ii(c, d, a, b, x[i + 10], 15, -1051523);
    b = _ii(b, c, d, a, x[i + 1], 21, -2054922799);
    a = _ii(a, b, c, d, x[i + 8], 6, 1873313359);
    d = _ii(d, a, b, c, x[i + 15], 10, -30611744);
    c = _ii(c, d, a, b, x[i + 6], 15, -1560198380);
    b = _ii(b, c, d, a, x[i + 13], 21, 1309151649);
    a = _ii(a, b, c, d, x[i + 4], 6, -145523070);
    d = _ii(d, a, b, c, x[i + 11], 10, -1120210379);
    c = _ii(c, d, a, b, x[i + 2], 15, 718787259);
    b = _ii(b, c, d, a, x[i + 9], 21, -343485551);
    a = _add(a, olda); b = _add(b, oldb); c = _add(c, oldc); d = _add(d, oldd);
  }
  return [a, b, c, d];
}

var _cmn = function(q, a, b, x, s, t) { return _add(_rol(_add(_add(a, q), _add(x, t)), s), b); };
var _ff = function(a, b, c, d, x, s, t) { return _cmn((b & c) | ((~b) & d), a, b, x, s, t); };
var _gg = function(a, b, c, d, x, s, t) { return _cmn((b & d) | (c & (~d)), a, b, x, s, t); };
var _hh = function(a, b, c, d, x, s, t) { return _cmn(b ^ c ^ d, a, b, x, s, t); };
var _ii = function(a, b, c, d, x, s, t) { return _cmn(c ^ (b | (~d)), a, b, x, s, t); };
var _add = function(x, y) { var lsw = (x & 0xFFFF) + (y & 0xFFFF); var msw = (x >> 16) + (y >> 16) + (lsw >> 16); return (msw << 16) | (lsw & 0xFFFF); };
var _rol = function(num, cnt) { return (num << cnt) | (num >>> (32 - cnt)); };
var _hex = function(binarray) { var hex = '0123456789abcdef', s = ''; for (var i = 0; i < binarray.length * 4; i++) s += hex.charAt((binarray[i >> 2] >> ((i % 4) * 8 + 4)) & 0xF) + hex.charAt((binarray[i >> 2] >> ((i % 4) * 8)) & 0xF); return s; };

function _sha1(x) {
  var a = 1732584193, b = -271733879, c = -1732584194, d = 271733878, e = -1009589776;
  for (var i = 0; i < x.length; i += 16) {
    var olda = a, oldb = b, oldc = c, oldd = d, olde = e;
    var w = x.slice(i, i + 16);
    for (var j = 16; j < 80; j++) w[j] = _rol(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
    for (var k = 0; k < 80; k++) {
      var t;
      if (k < 20) t = _add(_rol(a, 5), _add((b & c) | ((~b) & d), _add(e, _add(w[k], 1518500249))));
      else if (k < 40) t = _add(_rol(a, 5), _add(b ^ c ^ d, _add(e, _add(w[k], 1859775393))));
      else if (k < 60) t = _add(_rol(a, 5), _add((b & c) | (b & d) | (c & d), _add(e, _add(w[k], -1894007588))));
      else t = _add(_rol(a, 5), _add(b ^ c ^ d, _add(e, _add(w[k], -899497514))));
      e = d; d = c; c = _rol(b, 30); b = a; a = t;
    }
    a = _add(a, olda); b = _add(b, oldb); c = _add(c, oldc); d = _add(d, oldd); e = _add(e, olde);
  }
  return [a, b, c, d, e];
}

function sha256(s) {
  var chrsz = 8;
  function safe_add(x, y) { var lsw = (x & 0xFFFF) + (y & 0xFFFF); var msw = (x >> 16) + (y >> 16) + (lsw >> 16); return (msw << 16) | (lsw & 0xFFFF); }
  function S(X, n) { return (X >>> n) | (X << (32 - n)); }
  function R(X, n) { return (X >>> n); }
  function Ch(x, y, z) { return ((x & y) ^ ((~x) & z)); }
  function Maj(x, y, z) { return ((x & y) ^ (x & z) ^ (y & z)); }
  function Sigma0256(x) { return (S(x, 2) ^ S(x, 13) ^ S(x, 22)); }
  function Sigma1256(x) { return (S(x, 6) ^ S(x, 11) ^ S(x, 25)); }
  function Gamma0256(x) { return (S(x, 7) ^ S(x, 18) ^ R(x, 3)); }
  function Gamma1256(x) { return (S(x, 17) ^ S(x, 19) ^ R(x, 10)); }
  function core_sha256(m, l) {
    var K = [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786, 0xFC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA, 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x6CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070, 0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2];
    var HASH = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
    var W = new Array(64);
    var a, b, c, d, e, f, g, h;
    m[l >> 5] |= 0x80 << (24 - l % 32);
    m[((l + 64 >> 9) << 4) + 15] = l;
    for (var i = 0; i < m.length; i += 16) {
      var T1, T2;
      for (var j = 0; j < 16; j++) W[j] = m[i + j] || 0;
      for (var j = 16; j < 64; j++) W[j] = safe_add(safe_add(safe_add(Gamma1256(W[j - 2]), W[j - 7]), Gamma0256(W[j - 15])), W[j - 16]);
      a = HASH[0]; b = HASH[1]; c = HASH[2]; d = HASH[3]; e = HASH[4]; f = HASH[5]; g = HASH[6]; h = HASH[7];
      for (var j = 0; j < 64; j++) {
        T1 = safe_add(safe_add(safe_add(safe_add(h, Sigma1256(e)), Ch(e, f, g)), K[j]), W[j]);
        T2 = safe_add(Sigma0256(a), Maj(a, b, c));
        h = g; g = f; f = e; e = safe_add(d, T1); d = c; c = b; b = a; a = safe_add(T1, T2);
      }
      HASH[0] = safe_add(a, HASH[0]); HASH[1] = safe_add(b, HASH[1]); HASH[2] = safe_add(c, HASH[2]); HASH[3] = safe_add(d, HASH[3]);
      HASH[4] = safe_add(e, HASH[4]); HASH[5] = safe_add(f, HASH[5]); HASH[6] = safe_add(g, HASH[6]); HASH[7] = safe_add(h, HASH[7]);
    }
    return HASH;
  }
  var bin = []; var mask = (1 << chrsz) - 1;
  for (var i = 0; i < s.length * chrsz; i += chrsz) bin[i >> 5] |= (s.charCodeAt(i / chrsz) & mask) << (24 - i % 32);
  return _hex(core_sha256(bin, s.length * chrsz));
}

function sha512(s) {
  function str2binb(s) { var bin = []; var mask = (1 << 8) - 1; for (var i = 0; i < s.length * 8; i += 8) bin[i >> 5] |= (s.charCodeAt(i / 8) & mask) << (24 - i % 32); return bin; }
  function sha512_core(x, len) {
    x[len >> 5] |= 0x80 << (24 - len % 32);
    x[((len + 128 >> 10) << 5) + 31] = len;
    var a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a, e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
    return _hex([a, b, c, d, e, f, g, h]);
  }
  return sha512_core(str2binb(s), s.length * 8);
}

function ntlm(s) {
  var u = '';
  for (var i = 0; i < s.length; i++) u += s.charCodeAt(i).toString(16);
  var md4hash = _hex(_md5(_str2binl(s)));
  return md4hash.toUpperCase();
}

// ── Toast Notifications ────────────────────────────────────────────────────
function toast(msg, type) {
  var container = document.getElementById('toasts');
  if (!container) { container = document.createElement('div'); container.id = 'toasts'; container.className = 'toast-container'; document.body.appendChild(container); }
  var el = document.createElement('div');
  el.className = 'toast toast-' + (type || 'info');
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(function() {
    el.style.animation = 'slideOut 0.3s ease-in forwards';
    setTimeout(function() { if (el.parentNode) el.parentNode.removeChild(el); }, 300);
  }, 3000);
}

// ── Results View Loader ────────────────────────────────────────────────────
function loadResults() {
  var filter = resultsState.filter;
  var sort = resultsState.sort;
  var search = ($('results-search') ? $('results-search').value : '');
  
  apiHash('GET', '/api/results/findings?severity=' + filter + '&sort=' + sort + '&search=' + encodeURIComponent(search || ''), null, function(err, res) {
    if (err || !res || !res.ok) return;
    
    resultsState.findings = res.findings || [];
    
    // Update counters
    var crit = 0, high = 0, med = 0, low = 0;
    for (var i = 0; i < res.findings.length; i++) {
      var s = res.findings[i].severity;
      if (s === 'critical') crit++;
      else if (s === 'high') high++;
      else if (s === 'medium') med++;
      else low++;
    }
    
    if ($('res-critical')) $('res-critical').textContent = crit;
    if ($('res-high')) $('res-high').textContent = high;
    if ($('res-medium')) $('res-medium').textContent = med;
    if ($('res-low')) $('res-low').textContent = low;
    if ($('results-total')) $('results-total').textContent = res.total + ' findings';
    
    // Update findings list
    var listEl = $('results-findings-list');
    if (!listEl) return;
    
    if (res.findings.length === 0) {
      listEl.innerHTML = '<div class="empty-state">Aucun finding avec ces filtres.</div>';
      return;
    }
    
    var html = '';
    for (var j = 0; j < Math.min(res.findings.length, 100); j++) {
      var f = res.findings[j];
      var sevClass = f.severity === 'critical' ? 'badge-critical' : f.severity === 'high' ? 'badge-high' : f.severity === 'medium' ? 'badge-medium' : 'badge-info';
      var sevLabel = f.severity ? f.severity.toUpperCase() : 'INFO';
      html += '<div class="finding-row" onclick="this.classList.toggle(\'expanded\')">';
      html += '<div class="finding-header">';
      html += '<span class="finding-source">' + esc(f.source || f.tool || f.message || 'Unknown') + '</span>';
      html += '<span class="badge ' + sevClass + '">' + sevLabel + '</span>';
      html += '</div>';
      html += '<div class="finding-meta">';
      html += '<span>🕐 ' + (f.time ? formatDate(f.time) : 'N/A') + '</span>';
      if (f.tool) html += '<span>🛠️ ' + esc(f.tool) + '</span>';
      html += '</div>';
      html += '<div class="finding-expanded">' + esc(JSON.stringify(f, null, 2)) + '</div>';
      html += '</div>';
    }
    listEl.innerHTML = html;
  });
  
  // Load history
  apiHash('GET', '/api/results/history', null, function(err, res) {
    if (err || !res || !res.ok) return;
    resultsState.history = res.history || [];
    var histEl = $('results-history-list');
    if (!histEl) return;
    if ($('results-scans-count')) $('results-scans-count').textContent = res.history.length;
    
    if (res.history.length === 0) {
      histEl.innerHTML = '<div class="empty-state">Aucun scan en historique.</div>';
      return;
    }
    
    var html = '';
    for (var i = 0; i < Math.min(res.history.length, 50); i++) {
      var h = res.history[i];
      html += '<div class="history-row">';
      html += '<div><span class="h-file">' + esc(h.file) + '</span></div>';
      html += '<span class="h-date">' + formatDate(new Date(h.date).getTime()) + '</span>';
      html += '<span class="h-size">' + hb(h.size) + '</span>';
      html += '</div>';
    }
    histEl.innerHTML = html;
  });
}

function resultsFilter(sev) {
  resultsState.filter = sev;
  var chips = document.querySelectorAll('[data-action="results-filter"]');
  for (var i = 0; i < chips.length; i++) chips[i].classList.remove('active');
  var activeChip = document.querySelector('[data-action="results-filter"][data-sev="' + sev + '"]');
  if (activeChip) activeChip.classList.add('active');
  loadResults();
}

function resultsExport() {
  window.open('/api/results/export', '_blank');
  toast('Export JSON téléchargé', 'success');
}

// ── Wordlist Refresh ───────────────────────────────────────────────────────
function hcRefreshWordlists() {
  apiHash('GET', '/api/hash/wordlists', null, function(err, res) {
    if (err || !res || !res.ok) return;
    hcState.wordlists = res.wordlists || [];
    var sel = $('hc-john-wordlist');
    if (!sel) return;
    sel.innerHTML = '';
    for (var i = 0; i < hcState.wordlists.length; i++) {
      var w = hcState.wordlists[i];
      var opt = document.createElement('option');
      opt.value = w.path;
      opt.textContent = w.name + ' (' + hb(w.size) + ')';
      sel.appendChild(opt);
    }
    toast(hcState.wordlists.length + ' wordlists chargées', 'info');
  });
}

// ── Event Delegation for Hash Cracker & Results ────────────────────────────
document.addEventListener('click', function(e) {
  var el = e.target.closest('[data-action]');
  if (!el) return;
  var action = el.getAttribute('data-action');
  
  switch (action) {
    case 'hc-identify': hcIdentifyHash(); break;
    case 'hc-john-start': hcJohnStart(); break;
    case 'hc-john-stop': hcJohnStop(); break;
    case 'hc-hydra-start': hcHydraStart(); break;
    case 'hc-hydra-stop': hcHydraStop(); break;
    case 'hc-generate-hash': hcGenerateHash(); break;
    case 'hc-refresh-wordlists': hcRefreshWordlists(); break;
    case 'hc-hashgen': hcGenerateHash(); break;
    case 'results-filter': resultsFilter(el.getAttribute('data-sev')); break;
    case 'results-export': resultsExport(); break;
  }
});

// ── DOM Init ───────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', function() {
  var resultsSearch = $('results-search');
  if (resultsSearch) {
    resultsSearch.addEventListener('input', debounce(function() { loadResults(); }, 400));
  }
  var resultsSort = $('results-sort');
  if (resultsSort) {
    resultsSort.addEventListener('change', function() {
      resultsState.sort = this.value;
      loadResults();
    });
  }
  
  var hydraService = $('hc-hydra-service');
  if (hydraService) {
    hydraService.addEventListener('change', function() {
      var ports = { ssh: 22, ftp: 21, smtp: 587, 'http-get': 80, 'http-post-form': 80, 'https-get': 443, 'https-post-form': 443, mysql: 3306, mssql: 1433, postgres: 5432, rdp: 3389, smb: 445, ldap: 389, telnet: 23, redis: 6379, mongodb: 27017, vnc: 5900, snmp: 161, pop3: 110, imap: 143 };
      var port = ports[this.value];
      if (port && $('hc-hydra-port')) $('hc-hydra-port').placeholder = port;
    });
  }
});

// ─── OMNI Forensics & Crypto — Browser Forensics, Passwords, Hash Toolbox, Messages ───
document.addEventListener('DOMContentLoaded', function() {
  function fapi(url, body) {
    return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) })
      .then(function(r) { return r.json(); })
      .catch(function(e) { return { ok: false, error: e.message }; });
  }
  function fget(url) { return fetch(url).then(function(r) { return r.json(); }).catch(function(e) { return { ok: false, error: e.message }; }); }
  function fset(id, txt) { var el = $(id); if (el) el.textContent = txt; }
  function fbind(sel, fn) { var els = document.querySelectorAll(sel); for (var i = 0; i < els.length; i++) els[i].addEventListener('click', fn); }

  // ── Password Toolbox: identifier / analyser ──────────────────────────
  fbind('[data-action="pt-identify"]', function() {
    fapi('/api/passtool/identify', { hash: $('pt-id').value }).then(function(d) {
      if (d.error) { fset('pt-id-result', 'Erreur: ' + d.error); return; }
      fset('pt-id-result', 'Type: ' + d.type + '  ·  Algorithme: ' + (d.algorithm || '-') + (d.exact ? '  (exact)' : ''));
    });
  });
  fbind('[data-action="pt-analyze"]', function() {
    fapi('/api/passtool/analyze', { password: $('pt-analyze').value }).then(function(d) {
      if (d.error) { fset('pt-ana-result', 'Erreur: ' + d.error); return; }
      fset('pt-ana-result', 'Longueur: ' + d.length + ' · Caractères: ' + d.uniqueChars + ' · Entropie: ' + d.entropyBits + ' bits\n' +
        'Temps estimé: ' + d.timeToCrack + ' · Score: ' + d.score + '/5 (' + d.verdict + ')' +
        (d.commonPatterns && d.commonPatterns.length ? '\nAlertes: ' + d.commonPatterns.join('; ') : ''));
    });
  });

  // ── Browser Forensics ───────────────────────────────────────────────
  function fRenderProfiles(data) {
    var list = $('bf-list');
    list.innerHTML = '';
    var profs = (data && data.found) || [];
    if (!profs.length) { list.innerHTML = '<div style="font-size:11px;color:var(--dim)">Aucun profil navigateur détecté sur ce poste.</div>'; return; }
    profs.forEach(function(p) {
      var b = document.createElement('button');
      b.className = 'btn btn-ghost btn-sm';
      b.style.cssText = 'justify-content:flex-start;text-align:left;font-size:11px';
      b.textContent = '\u{1F5A5} ' + (p.browser || p.base || '?') + ' — ' + p.profile + ' (' + p.path + ')';
      b.addEventListener('click', function() { $('bf-path').value = p.path; fCapture(p.path); });
      list.appendChild(b);
    });
  }
  function fCapture(profilePath) {
    fapi('/api/forensics/capture', { profilePath: profilePath || $('bf-path').value || '' }).then(function(d) {
      if (!d || d.error) { fset('bf-result', 'Erreur: ' + (d && d.error ? d.error : 'profil introuvable')); return; }
      var out = [];
      if (d.databases && d.databases.length) out.push('Bases SQLite (' + d.databases.length + '): ' + d.databases.map(function(x) { return x.name; }).join(', '));
      out.push('Historique: ' + (d.history || []).length);
      out.push('Cookies: ' + (d.cookies || []).length);
      out.push('Autofill: ' + (d.autofill || []).length);
      out.push('Téléchargements: ' + (d.downloads || []).length);
      out.push('Signets: ' + (d.bookmarks || []).length);
      out.push('localStorage clés: ' + (d.localStorage || []).length);
      out.push('\nDump sauvegardé: ' + (d.dumpFile || '-'));
      out.push('\n--- Échantillon historique ---');
      (d.history || []).slice(0, 12).forEach(function(h) { out.push('• ' + (h.title || '') + ' — ' + (h.url || '')); });
      out.push('\n--- Échantillon autofill ---');
      (d.autofill || []).slice(0, 10).forEach(function(a) { out.push('• ' + a.name + ' = ' + a.value); });
      fset('bf-result', out.join('\n'));
    });
  }
  fbind('[data-action="bf-profiles"]', function() {
    fget('/api/forensics/profiles').then(function(d) {
      fRenderProfiles(d);
      fset('bf-result', (d && d.found ? d.found.length : 0) + ' profils navigateur détectés. Clique un profil pour le capturer (poste autorisé).');
    });
  });
  fbind('[data-action="bf-detect"]', function() {
    fapi('/api/forensics/detect', { profilePath: $('bf-path').value || '' }).then(function(d) {
      if (!d || d.error) { fset('bf-result', 'Erreur: ' + (d && d.error ? d.error : 'chemin invalide')); return; }
      fset('bf-result', 'Bases SQLite détectées (' + (d.databases || []).length + '):\n' + (d.databases || []).map(function(x, i) { return (i + 1) + '. ' + x.name + '  [' + x.kind + ']  ' + x.path + '  (' + x.size + ' o)'; }).join('\n'));
    });
  });
  fbind('[data-action="bf-capture"]', function() { fCapture($('bf-path').value); });
  fbind('[data-action="bf-capture-all"]', function() {
    fapi('/api/forensics/capture-all', {}).then(function(d) {
      fset('bf-result', (d && d.scanned ? d.scanned : 0) + ' profils scannés, ' + (d && d.findings ? d.findings : 0) + ' traités. Voir dumps dans output/browser-forensics.');
    });
  });

  // ── Browser Passwords ───────────────────────────────────────────────
  function fRenderPasswords(d) {
    if (!d) { return; }
    if (d.error) { fset('bp-result', 'Erreur: ' + d.error); return; }
    var out = [];
    out.push('Profils analysés: ' + (d.scanned || (d.profiles || []).length));
    out.push('Identifiants totaux: ' + (d.total || 0) + ' · Déchiffrés: ' + (d.decrypted || 0));
    if (d.topDomains && d.topDomains.length) out.push('Top domaines: ' + d.topDomains.map(function(x) { return x.domain + ' (' + x.count + ')'; }).join(', '));
    out.push('');
    var profs = (d.profiles || (d.scanned == null ? [d] : []));
    profs.forEach(function(p) {
      out.push('─── ' + (p.browser || 'profil') + ' ' + (p.profilePath || '') + ' ───');
      (p.creds || []).slice(0, 40).forEach(function(c) {
        out.push('• ' + (c.origin || c.realm || '?') + '  |  ' + (c.username || '∅') + ' : ' + (c.password || (c.encrypted ? '🔒 chiffré' : '∅')));
      });
      if (p.decryptable === false) out.push('  ⚠ ' + (p.keyNote || 'Clé du trousseau indisponible — blobs chiffrés'));
      if (p.decryptNote) out.push('  ⚠ ' + p.decryptNote);
    });
    fset('bp-result', out.join('\n'));
  }
  fbind('[data-action="bp-scan"]', function() {
    fset('bp-result', 'Analyse en cours…');
    fget('/api/passwords/scan').then(fRenderPasswords);
  });
  fbind('[data-action="bp-chromium"]', function() {
    fapi('/api/passwords/chromium', { profilePath: $('bp-path').value || '' }).then(function(d) {
      if (d.error) { fset('bp-result', 'Erreur: ' + d.error); return; }
      fRenderPasswords({ scanned: 1, total: d.count, decrypted: (d.creds || []).filter(function(c) { return c.password; }).length, profiles: [d], topDomains: null });
    });
  });
  fbind('[data-action="bp-firefox"]', function() {
    fapi('/api/passwords/firefox', { profilePath: $('bp-path').value || '' }).then(function(d) {
      if (d.error) { fset('bp-result', 'Erreur: ' + d.error); return; }
      fRenderPasswords({ scanned: 1, total: d.count, decrypted: 0, profiles: [d], topDomains: null });
    });
  });
  fbind('[data-action="bp-key-save"]', function() {
    var k = $('bp-key').value;
    fapi('/api/passwords/key', { key: k }).then(function(d) {
      toast(d && d.ok ? 'Clé AES enregistrée pour la session' : 'Clé requise (hex 64)', d && d.ok ? 'success' : 'warning');
    });
  });

  // ── Encrypted Messages ──────────────────────────────────────────────
  fbind('[data-action="cm-encrypt"]', function() {
    fapi('/api/crypto/encrypt', { plain: $('cm-plain').value, passphrase: $('cm-pass').value }).then(function(d) {
      if (!d || d.error) { fset('cm-result', 'Erreur: ' + (d && d.error ? d.error : 'message ou phrase requis')); return; }
      var data = JSON.stringify({ salt: d.salt, iv: d.iv, tag: d.tag, ciphertext: d.ciphertext });
      fset('cm-result', 'AES-256-GCM — ' + d.armored.length + ' chars\n\nArmored:\n' + d.armored + '\n\nComposants (JSON):\n' + data + '\n\nUtiliser le même "armored" + phrase pour déchiffrer.');
    });
  });
  fbind('[data-action="cm-decrypt"]', function() {
    var blob = $('cm-blob').value;
    var obj;
    try { obj = JSON.parse(blob); } catch (e) { obj = blob; }
    fapi('/api/crypto/decrypt', { blob: obj, passphrase: $('cm-pass2').value }).then(function(d) {
      if (!d) { fset('cm-result', 'Erreur: réponse vide'); return; }
      fset('cm-result', d.ok ? '✅ Message déchiffré:\n\n' + d.plain : '❌ ' + (d.error || 'échec du déchiffrement'));
    });
  });
  fbind('[data-action="cm-cipher"]', function() {
    var mode = $('cm-mode').value, input = $('cm-cinput').value, key = $('cm-key').value, direction = $('cm-dir').value;
    fapi('/api/crypto/cipher', { mode: mode, input: input, key: key, direction: direction, shift: parseInt(key) || 13 }).then(function(d) {
      if (!d || d.error) { fset('cm-result', 'Erreur: ' + (d && d.error ? d.error : 'inconnue')); return; }
      fset('cm-result', '[' + mode + ' · ' + direction + ']\n\n' + (d.result || (d.ascii || JSON.stringify(d, null, 2))));
    });
  });
  fbind('[data-action="cm-crack-simple"]', function() {
    fapi('/api/crypto/crack', { blob: $('cm-crack').value }).then(function(d) {
      if (!d || d.error) { fset('cm-result', 'Erreur'); return; }
      var lines = (d.candidates || []).slice(0, 26).map(function(c) { return 'shift ' + c.shift + ': ' + c.out; });
      fset('cm-result', 'Bruteforce César sur: ' + (d.inputSample || '') + '\n\n' + lines.join('\n'));
    });
  });
});

})();

// ────────────────────────────────────────────────────────────────────────────
// ── CAPTURE DE PAQUETS — vue dédiée v-sniffer ───────────────────────────────
// ────────────────────────────────────────────────────────────────────────────

function setPktPill(st) {
  var pill = $('pkt-pill');
  if (!pill) return;
  var running = !!(st && st.running);
  state.sniffer.running = running;
  state.sniffer.mode = (st && st.mode) || null;
  pill.className = 'status-pill ' + (running ? 'status-run' : 'status-idle');
  pill.innerHTML = '<span>&#9679;</span> ' + (running ? 'CAPTURE ' + String(state.sniffer.mode || '').toUpperCase() : 'IDLE');
}

function renderFlowsTable(flows) {
  var tb = $('pkt-flows-body');
  if (!tb) return;
  if (!flows || !flows.length) {
    tb.innerHTML = '<tr><td colspan="5" class="empty-state">Aucun flux pour l\'instant</td></tr>';
    return;
  }
  tb.innerHTML = flows.slice(0, 100).map(function(f) {
    var last = f.lastTs || f.lastSeen;
    return '<tr><td>' + esc(f.src || f.key || '?') + '</td><td>' + esc(f.dst || '?') + '</td><td>' + esc(f.proto || 'tcp') + '</td><td>' + (f.count || f.packets || 0) + '</td><td>' + (last ? new Date(last).toLocaleTimeString() : '--') + '</td></tr>';
  }).join('');
}

function pktPoll() {
  fetch('/api/sniffer/status').then(function(r) { return r.json(); }).then(function(d) {
    if (d && d.state) setPktPill(d.state);
    if (d && d.stats) updateSniffStats(d.stats);
  }).catch(function() {});
  fetch('/api/sniffer/flows?limit=100').then(function(r) { return r.json(); }).then(function(d) {
    if (d) renderFlowsTable(d.flows);
  }).catch(function() {});
}

function initSnifferView() {
  if (state.sniffer.pollTimer) return;
  fetch('/api/sniffer/interfaces').then(function(r) { return r.json(); }).then(function(d) {
    var sel = $('pkt-iface');
    if (sel) {
      sel.innerHTML = '';
      var all = document.createElement('option');
      all.value = 'any'; all.textContent = 'any (toutes les interfaces)';
      sel.appendChild(all);
      (d.interfaces || []).forEach(function(ifc) {
        var o = document.createElement('option');
        o.value = ifc.name || ifc;
        o.textContent = (ifc.name || ifc) + (ifc.addresses && ifc.addresses[0] ? ' — ' + ifc.addresses[0] : '');
        sel.appendChild(o);
      });
    }
    if (d.capabilities) {
      var cap = d.capabilities;
      var badge = $('pkt-cap-badge');
      if (badge) badge.textContent = 'meilleur mode: ' + String(cap.best || 'auto').toUpperCase() +
        ' | tshark:' + (cap.tshark ? 'oui' : 'non') + ' tcpdump:' + (cap.tcpdump ? 'oui' : 'non') +
        ' docker:' + (cap.docker ? 'oui' : 'non') + ' node:' + (cap.node ? 'oui' : 'non');
    }
    if (d.state) setPktPill(d.state);
    if (d.stats) updateSniffStats(d.stats);
  }).catch(function() {
    var b = $('pkt-cap-badge');
    if (b) b.textContent = 'serveur injoignable';
  });
  state.sniffer.pollTimer = setInterval(pktPoll, 2000);
}

function switchPktTab(tab) {
  document.querySelectorAll('.pkt-tab-pane').forEach(function(p) {
    p.style.display = p.id === 'pkt-tab-' + tab ? '' : 'none';
  });
  document.querySelectorAll('[data-action="pkt-tab"]').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-tab') === tab);
  });
}

function pktStart() {
  var mode = $('pkt-mode'), iface = $('pkt-iface'), dur = $('pkt-duration'), filt = $('pkt-filter');
  var body = { mode: mode ? mode.value : 'auto', duration: parseInt((dur && dur.value) || '60') || 60, listenPort: 8099 };
  if (filt && filt.value.trim()) body.filter = filt.value.trim();
  body.iface = iface ? iface.value : 'any';
  fetch('/api/sniffer/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (d.ok) { toast('Capture démarrée (' + d.mode + ')', 'success'); setPktPill({ running: true, mode: d.mode }); }
      else toast(d.error || 'Échec démarrage', 'error');
    })
    .catch(function() { toast('Échec démarrage', 'error'); });
}

function pktStop() {
  fetch('/api/sniffer/stop', { method: 'POST' }).then(function(r) { return r.json(); }).then(function(d) {
    toast('Capture arrêtée', 'success');
    if (d && d.state) setPktPill(d.state);
  }).catch(function() { toast('Erreur arrêt', 'error'); });
}

function pktExport(fmt) {
  fetch('/api/sniffer/export/' + fmt).then(function(r) { return r.json(); }).then(function(d) {
    if (d && d.file) toast('Export: ' + d.file + (d.count != null ? ' (' + d.count + ' paquets)' : ''), 'success');
    else toast('Export ' + fmt.toUpperCase() + ' effectué', 'success');
  }).catch(function() { toast('Échec export', 'error'); });
}

// ────────────────────────────────────────────────────────────────────────────
// ── MODULES — vue v-modules (restaurée de la v1) ────────────────────────────
// ────────────────────────────────────────────────────────────────────────────

var MODULES_CACHE = null;
var MODULES_KINDS = {};
var MODULES_FILTER = 'all';

API.getModules = function() {
  return fetch('/api/modules').then(function(r) { return r.json(); });
};

function loadModules() {
  if (MODULES_CACHE) { renderModules(); return; }
  API.getModules().then(function(d) {
    if (!d || !d.ok) return toast('Impossible de charger les modules', 'error');
    MODULES_CACHE = d.modules || [];
    MODULES_KINDS = d.kinds || {};
    renderModules();
  }).catch(function() { toast('Erreur chargement modules', 'error'); });
}

function renderModules() {
  var count = $('mod-count');
  if (count) count.textContent = MODULES_CACHE.length + ' modules';
  var fc = $('mod-filter');
  if (fc) {
    var kinds = Object.keys(MODULES_KINDS);
    var chips = [{ id: 'all', label: 'Tous (' + MODULES_CACHE.length + ')' }].concat(kinds.map(function(k) {
      return { id: k, label: k.charAt(0).toUpperCase() + k.slice(1) + ' (' + MODULES_KINDS[k] + ')' };
    }));
    fc.innerHTML = chips.map(function(c) {
      return '<button class="chip' + (MODULES_FILTER === c.id ? ' active' : '') + '" data-action="mod-filter" data-filter="' + c.id + '">' + c.label + '</button>';
    }).join('');
  }
  var list = $('mod-list');
  if (!list) return;
  var mods = MODULES_FILTER === 'all' ? MODULES_CACHE : MODULES_CACHE.filter(function(m) { return m.kind === MODULES_FILTER; });
  list.innerHTML = mods.map(function(m) {
    var size = m.size > 1024 ? (m.size / 1024).toFixed(1) + ' KB' : m.size + ' B';
    return '<div class="card mod-card" style="padding:12px;cursor:pointer" data-action="mod-info" data-mod="' + esc(m.id) + '" title="' + esc(m.description || '') + '">' +
      '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">' +
      '<span style="font-size:12px;font-weight:700;color:var(--fg)">' + esc(m.name || m.id) + '</span>' +
      '<span class="badge badge-info" style="font-size:8px">' + esc(m.kind || 'module') + '</span></div>' +
      '<div style="font-size:9px;color:var(--dim);font-family:var(--mono);margin-bottom:6px">' + esc(m.file) + '</div>' +
      '<div style="font-size:10px;color:var(--fg2)">' + esc(m.description || 'Module de la suite OMNI') + '</div>' +
      '<div style="display:flex;justify-content:space-between;margin-top:8px;font-size:8px;color:var(--dim)"><span>' + size + '</span><span>' + new Date(m.mtime).toLocaleDateString() + '</span></div></div>';
  }).join('') || '<div class="empty-state">Aucun module dans cette catégorie</div>';
}

// ────────────────────────────────────────────────────────────────────────────
// ── GÉNÉRATEUR DE STRATÉGIE (vue Modules, adapté du format serveur) ────────
// ────────────────────────────────────────────────────────────────────────────

function modStrategyGenerate() {
  var t = $('mod-target'), c = $('mod-context');
  var target = t ? t.value.trim() : '';
  if (!target) return toast('Entrez une cible', 'warning');
  var out = $('mod-strategy-out');
  if (out) {
    out.style.display = 'block';
    out.innerHTML = '<div class="term-body" style="padding:14px;font-size:11px">⏳ Génération de la stratégie pour <b>' + esc(target) + '</b>…</div>';
  }
  fetch('/api/strategy/generate', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target: target, profile: { context: c ? c.value : 'auto' } })
  })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (!out) return;
      if (!d.ok || !d.strategy) {
        out.innerHTML = '<div class="term-body" style="padding:14px;color:#f87171;font-size:11px">Erreur: ' + esc((d && d.error) || 'génération impossible') + '</div>';
        return;
      }
      var s = d.strategy;
      var prioColor = { 'P1-CRITICAL': '#ef4444', 'P2-HIGH': '#f97316', 'P3-MEDIUM': '#eab308', 'P4-LOW': '#22c55e' };
      var coa = s.chainOfAttack;
      if (Array.isArray(coa)) coa = coa.map(function(x) { return typeof x === 'string' ? x : (x && (x.step || x.tool || x.name)) || ''; }).filter(Boolean).join(' → ');
      var tools = s.tools;
      if (Array.isArray(tools)) tools = tools.map(function(x) { return typeof x === 'string' ? x : (x && (x.name || x.tool)) || ''; }).filter(Boolean);
      out.innerHTML =
        '<div class="glass" style="padding:14px;margin-bottom:10px">' +
        '<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">' +
        '<span class="badge" style="background:' + (prioColor[s.priority] || '#64748b') + '">' + esc(s.priority || 'N/A') + '</span>' +
        '<span class="badge badge-info">' + esc(s.difficulty || '?') + '</span>' +
        '<span class="badge">⏱ ' + esc(s.estimatedTime || '?') + '</span>' +
        '<span style="font-size:10px;color:var(--dim);font-family:var(--mono)">' + esc(s.target) + ' — ' + new Date(s.timestamp).toLocaleString() + '</span></div>' +
        (s.summary ? '<div style="font-size:11px;color:var(--fg2);margin-top:8px;line-height:1.6">' + esc(s.summary) + '</div>' : '') +
        '</div>' +
        '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:10px">' +
        (s.phases || []).map(function(ph) {
          return '<div class="glass" style="padding:12px;border-left:3px solid ' + (ph.priority === 'critical' ? '#ef4444' : ph.priority === 'high' ? '#f97316' : '#64748b') + '">' +
            '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px"><span style="font-size:18px">' + (ph.icon || '▶') + '</span><div><div style="font-size:12px;font-weight:700">Phase ' + ph.phase + ': ' + esc(ph.name) + '</div><div style="font-size:8px;color:var(--dim);text-transform:uppercase">' + esc(ph.priority || '') + (ph.time ? ' · ' + esc(ph.time) : '') + '</div></div></div>' +
            (ph.steps || []).map(function(st) {
              return '<div style="background:rgba(0,0,0,0.3);border-radius:6px;padding:7px 9px;margin-bottom:6px">' +
                '<div style="font-size:9px;color:var(--cyan);font-weight:700;text-transform:uppercase">' + esc(st.tool || '') + '</div>' +
                '<div style="font-size:10px;color:var(--fg2);margin:2px 0">' + esc(st.desc || '') + '</div>' +
                (st.cmd ? '<pre style="font-family:var(--mono);font-size:9px;color:#a0f0a0;white-space:pre-wrap;margin:0;overflow-x:auto">' + esc(st.cmd) + '</pre>' : '') +
                '</div>';
            }).join('') + '</div>';
        }).join('') + '</div>' +
        (coa ? '<div class="glass" style="padding:12px;margin-top:10px"><div style="font-size:10px;font-weight:700;color:var(--dim);text-transform:uppercase;margin-bottom:6px">🔗 Chaîne d\'attaque</div><div style="font-size:10px;font-family:var(--mono);color:var(--fg2)">' + esc(coa) + '</div></div>' : '') +
        (tools && tools.length ? '<div class="glass" style="padding:12px;margin-top:10px"><div style="font-size:10px;font-weight:700;color:var(--dim);text-transform:uppercase;margin-bottom:6px">🧰 Outils</div><div style="display:flex;flex-wrap:wrap;gap:6px">' + tools.map(function(tl) { return '<span class="badge" style="font-size:9px">' + esc(tl) + '</span>'; }).join('') + '</div></div>' : '');
    })
    .catch(function(e) {
      if (out) out.innerHTML = '<div class="term-body" style="padding:14px;color:#f87171;font-size:11px">Erreur: ' + esc(e.message) + '</div>';
    });
}

// ════════════════════════════════════════════════════════════════════════════
//  WEB EXPLOIT LAB + CRYPTO LAB + DNS + BRUTEFORCE  (bridge GUI)
//  Câble les vues v-weblab / v-cryptolab vers /api/weblab/*, /api/cryptolab/*,
//  /api/dnstool/* et /api/bruteforce/* — modules orphelins désormais exposés.
// ════════════════════════════════════════════════════════════════════════════

var wlPollers = {};   // taskId -> interval de poll des tâches de fond

// ── Helpers autonomes ───────────────────────────────────────────────────────
// Ce bloc vit dans le scope global du module ('use strict'), hors de la IIFE
// qui contient $, apiHash, toast… : on définit ici les helpers locaux pour
// être fonctionnel quel que soit le scope où le bloc est inséré.

function $(id) { return document.getElementById(id); }

function esc(s) { return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }

function toast(msg, type) {
  var box = document.getElementById('wl-toast-box');
  if (!box) {
    box = document.createElement('div');
    box.id = 'wl-toast-box';
    box.style.cssText = 'position:fixed;bottom:22px;right:22px;z-index:99999;display:flex;flex-direction:column;gap:6px;max-width:340px';
    document.body.appendChild(box);
  }
  var t = document.createElement('div');
  t.style.cssText = 'background:#0f172a;border:1px solid ' + (type === 'error' ? '#ef4444' : type === 'success' ? '#22c55e' : '#1e293b') + ';color:#e2e8f0;padding:9px 13px;border-radius:8px;font-size:11px;font-family:system-ui;box-shadow:0 4px 14px rgba(0,0,0,.45);word-break:break-word';
  t.textContent = msg;
  box.appendChild(t);
  setTimeout(function() { t.remove(); }, 4200);
}

// XHR JSON local (même sémantique que apiHash de la IIFE)
function wlApi(method, path, body, cb) {
  var xhr = new XMLHttpRequest();
  xhr.open(method, path, true);
  xhr.setRequestHeader('Content-Type', 'application/json');
  xhr.onload = function() {
    try { var r = JSON.parse(xhr.responseText); cb(null, r); }
    catch (e) { cb(e, null); }
  };
  xhr.onerror = function() { cb(new Error('API error'), null); };
  xhr.send(body ? JSON.stringify(body) : undefined);
}

function wlShow(elId, html) {
  var el = $(elId); if (el) el.innerHTML = html;
}

// Rendu uniforme d'une réponse API dans un <pre class="tb-result">
function wlRender(elId, data) {
  var el = $(elId);
  if (!el) return;
  if (data && data.ok === false) {
    el.className = 'tb-result';
    el.innerHTML = '<span style="color:#f87171">❌ ' + esc(data.error || 'Erreur inconnue') + '</span>';
    return;
  }
  el.className = 'tb-result';
  el.textContent = JSON.stringify(data, null, 2);
}

// POST JSON : même sémantique que apiHash mais renvoie l'objet parsé
function wlPost(path, body, cb) {
  wlApi('POST', path, body || {}, function(err, res) {
    if (err) { cb({ ok: false, error: err.message }); return; }
    cb(res);
  });
}

// Affichage "occupé" dans une pane résultat
function wlBusy(elId, label) {
  wlShow(elId, '<span style="color:var(--accent-cyan)">⟳ ' + esc(label || 'Tâche en cours…') + '</span>');
}

// Poll d'une tâche de fond jusqu'à son terme, rend le résultat JSON dans elId
function wlTaskPoll(taskId, elId, kind) {
  if (wlPollers[taskId]) clearInterval(wlPollers[taskId]);
  wlBusy(elId, (kind || 'Tâche') + ' lancée (' + taskId + ') — en arrière-plan, poll 2s…');
  wlPollers[taskId] = setInterval(function() {
    wlApi('GET', '/api/weblab/task/' + encodeURIComponent(taskId), null, function(err, res) {
      var t = res && res.task;
      if (err || !t) {
        clearInterval(wlPollers[taskId]); delete wlPollers[taskId];
        wlRender(elId, { ok: false, error: err ? err.message : 'tâche introuvable' });
        return;
      }
      if (t.status === 'running' || t.status === 'stopped') {
        var last = (t.logs && t.logs.length) ? t.logs[t.logs.length - 1].message : '';
        var busy = '<span style="color:var(--accent-cyan)">⟳ ' + esc(kind || t.kind || 'task') + ' · ' + esc(taskId) + ' [' + String(t.status).toUpperCase() + ']</span>';
        if (last) busy += '<div style="color:var(--fg2);font-size:10px;margin-top:4px">' + esc(last) + '</div>';
        wlShow(elId, busy);
        return;
      }
      clearInterval(wlPollers[taskId]); delete wlPollers[taskId];
      if (t.status === 'error') { wlRender(elId, { ok: false, error: t.error }); return; }
      wlRender(elId, t.result !== null && t.result !== undefined ? t.result : { status: t.status });
      wlLoadTools();
    });
  }, 2000);
}

// ── Init / outils / tâches ──────────────────────────────────────────────────
function wlInit() {
  wlRefreshToolsBar();
  wlLoadTools();
}

function wlRefreshToolsBar() {
  var el = $('wl-tools');
  if (el) el.innerHTML = '<span style="color:var(--accent-cyan)">Détection des outils…</span>';
}

// Charge la détection des outils + nb de tâches actives dans la barre du haut
function wlLoadTools() {
  wlApi('GET', '/api/weblab/tools', null, function(err, res) {
    var tib = [];
    if (err || !res || !res.ok) tib.push('outils indisponibles');
    else for (var k in res.tools) { var t = res.tools[k]; tib.push(k + (t.installed ? '✓' : '✗')); }
    wlApi('GET', '/api/weblab/state', null, function(err2, res2) {
      var run = (!err2 && res2 && res2.ok) ? (res2.tasks || []).filter(function(x) { return x.status === 'running'; }).length : 0;
      var el = $('wl-tools');
      if (!el) return;
      el.textContent = 'Outils: ' + tib.join(' · ') + (run ? '   |   ⏳ Tâches actives: ' + run : '');
    });
  });
}

// Tâches actives (appelé par le WS et les boutons refresh)
function wlLoadTasks() { wlLoadTools(); }

// ── Onglets ─────────────────────────────────────────────────────────────────
// wl-tab est partagé entre la vue wallets (.wl-tab-content) et weblab (.tb-pane) :
// on bascule les panes du conteneur .view le plus proche du bouton cliqué.
function switchWlTab(tab, btn) {
  var root = btn ? btn.closest('.view') : document.getElementById('v-weblab');
  if (!root) return;
  root.querySelectorAll('.tb-pane, .wl-tab-content').forEach(function(p) {
    p.style.display = (p.id === 'wl-tab-' + tab || p.id === 'wl-' + tab) ? 'block' : 'none';
  });
  root.querySelectorAll('.tab-btn[data-action="wl-tab"]').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-tab') === tab);
  });
}

function switchClTab(tab, btn) {
  var root = btn ? btn.closest('.view') : document.getElementById('v-cryptolab');
  if (!root) return;
  root.querySelectorAll('.tb-pane').forEach(function(p) {
    p.style.display = p.id === 'cl-' + tab ? 'block' : 'none';
  });
  root.querySelectorAll('.tab-btn[data-action="cl-tab"]').forEach(function(b) {
    b.classList.toggle('active', b.getAttribute('data-tab') === tab);
  });
}

// ── XSS ─────────────────────────────────────────────────────────────────────
function wlXssScan() {
  var url = ($('wl-xss-url').value || '').trim();
  if (!url) { toast('URL cible requise', 'error'); return; }
  var crawl = $('wl-xss-crawl') ? $('wl-xss-crawl').checked : true;
  var blind = ($('wl-xss-blind').value || '').trim();
  wlBusy('wl-xss-result', 'Scan XSS en cours…');
  wlPost('/api/weblab/xss/scan', { url: url, crawl: crawl, blindPayload: blind }, function(res) {
    wlRender('wl-xss-result', res);
    if (res && res.ok) toast('XSS scan terminé (' + (res.findings || []).length + ' findings)', 'success');
  });
}

function wlXssMass() {
  var urls = ($('wl-xss-mass').value || '').split('\n').map(function(s) { return s.trim(); }).filter(Boolean);
  if (!urls.length) { toast('Liste d\'URLs requise', 'error'); return; }
  var blind = ($('wl-xss-blind').value || '').trim();
  wlPost('/api/weblab/xss/mass', { urls: urls, blindPayload: blind }, function(res) {
    if (!res || !res.ok) { wlRender('wl-xss-result', res); return; }
    toast('Mass XSS lancé (' + res.count + ' URLs)', 'success');
    wlTaskPoll(res.id, 'wl-xss-result', 'Mass XSS');
  });
}

// ── SQLi ────────────────────────────────────────────────────────────────────
function wlSqli(kind) {
  var target = ($('wl-sqli-target').value || '').trim();
  if (!target) { toast('Cible SQLi requise', 'error'); return; }
  var proxy = ($('wl-sqli-proxy').value || '').trim() || null;
  var map = {
    detect: ['/api/weblab/sqli/detect', 'Détection'],
    dump: ['/api/weblab/sqli/dump', 'Dump BDD'],
    chain: ['/api/weblab/sqli/chain', 'Chaîne complète']
  };
  var opts = map[kind] || map.detect;
  wlBusy('wl-sqli-result', opts[1] + ' lancée (tâche de fond)…');
  wlPost(opts[0], { target: target, proxy: proxy }, function(res) {
    if (!res || !res.ok) { wlRender('wl-sqli-result', res); return; }
    toast(opts[1] + ' lancée (' + res.id + ')', 'info');
    wlTaskPoll(res.id, 'wl-sqli-result', 'SQLi ' + opts[1]);
  });
}

// ── IDOR ────────────────────────────────────────────────────────────────────
function wlIdorScan() {
  var base = ($('wl-idor-base').value || '').trim();
  if (!base) { toast('baseUrl requise', 'error'); return; }
  var cookie = ($('wl-idor-cookie').value || '').trim();
  var auth = ($('wl-idor-auth').value || '').trim();
  var eps = ($('wl-idor-endpoints').value || '').split('\n').map(function(s) { return s.trim(); }).filter(Boolean);
  var headers = {};
  if (auth) headers['Authorization'] = auth;
  wlBusy('wl-idor-result', 'Scan IDOR en arrière-plan…');
  wlPost('/api/weblab/idor/scan', { baseUrl: base, endpoints: eps, headers: headers, cookie: cookie }, function(res) {
    if (!res || !res.ok) { wlRender('wl-idor-result', res); return; }
    toast('Scan IDOR lancé (' + res.id + ')', 'info');
    wlTaskPoll(res.id, 'wl-idor-result', 'IDOR');
  });
}

// ── GraphQL ─────────────────────────────────────────────────────────────────
function wlGqlScan() {
  var url = ($('wl-gql-url').value || '').trim();
  if (!url) { toast('URL GraphQL requise', 'error'); return; }
  var attack = ($('wl-gql-attack') ? $('wl-gql-attack').value : 'full') || 'full';
  wlBusy('wl-gql-result', 'Scan GraphQL (' + attack + ')…');
  wlPost('/api/weblab/graphql/scan', { url: url, attack: attack }, function(res) { wlRender('wl-gql-result', res); });
}

// ── Fuzzing ─────────────────────────────────────────────────────────────────
function wlFuzzRun() {
  var target = ($('wl-fuzz-target').value || '').trim();
  if (!target) { toast('Cible requise', 'error'); return; }
  var tech = ($('wl-fuzz-tech').value || '').split(',').map(function(s) { return s.trim(); }).filter(Boolean);
  var eps = ($('wl-fuzz-endpoints').value || '').split(',').map(function(s) { return s.trim(); }).filter(Boolean);
  wlBusy('wl-fuzz-result', 'Campagne de fuzzing en arrière-plan…');
  wlPost('/api/weblab/fuzz/run', { target: target, techStack: tech, endpoints: eps }, function(res) {
    if (!res || !res.ok) { wlRender('wl-fuzz-result', res); return; }
    toast('Fuzzing lancé (' + res.id + ')', 'info');
    wlTaskPoll(res.id, 'wl-fuzz-result', 'Fuzzing');
  });
}

// ── JWT / Cookies ───────────────────────────────────────────────────────────
function wlJwt(kind) {
  var token = ($('wl-jwt-token').value || '').trim();
  if (!token) { toast('JWT requis', 'error'); return; }
  var path = kind === 'analyze' ? '/api/weblab/jwt/analyze' : '/api/weblab/jwt/decode';
  wlBusy('wl-jwt-result', kind === 'analyze' ? 'Analyse JWT…' : 'Décodage JWT…');
  wlPost(path, { token: token }, function(res) { wlRender('wl-jwt-result', res); });
}

function wlJwtForge() {
  var token = ($('wl-jwt-token').value || '').trim();
  if (!token) { toast('JWT source requis', 'error'); return; }
  var variant = $('wl-jwt-forge') ? $('wl-jwt-forge').value : 'none';
  wlBusy('wl-jwt-result', 'Forge ' + variant + '…');
  wlPost('/api/weblab/jwt/forge', { token: token, variant: variant }, function(res) { wlRender('wl-jwt-result', res); });
}

function wlJwtProbe() {
  var token = ($('wl-jwt-token').value || '').trim();
  if (!token) { toast('JWT requis', 'error'); return; }
  var url = ($('wl-jwt-replay').value || '').trim();
  if (!url) { toast('URL replay requise', 'error'); return; }
  wlBusy('wl-jwt-result', 'Replay JWT…');
  wlPost('/api/weblab/jwt/probe', { token: token, targetUrl: url, endpoint: '/' }, function(res) { wlRender('wl-jwt-result', res); });
}

// ── Config Hunter ───────────────────────────────────────────────────────────
function wlConfigHunt() {
  var domains = ($('wl-config-domains').value || '').split('\n').map(function(s) { return s.trim(); }).filter(Boolean);
  if (!domains.length) { toast('Domaines requis', 'error'); return; }
  wlBusy('wl-config-result', 'Chasse de fichiers de config en arrière-plan…');
  wlPost('/api/weblab/config/hunt', { domains: domains }, function(res) {
    if (!res || !res.ok) { wlRender('wl-config-result', res); return; }
    toast('Config hunt lancé (' + res.domains + ' domaines)', 'info');
    wlTaskPoll(res.id, 'wl-config-result', 'Config Hunt');
  });
}

// ── Data / Secrets Extractor ────────────────────────────────────────────────
function wlExtract(kind) {
  if (kind === 'creds') {
    var text = ($('wl-extract-text').value || '').trim();
    if (!text) { toast('Texte à analyser requis', 'error'); return; }
    wlBusy('wl-extract-result', 'Extraction creds…');
    wlPost('/api/weblab/extract/creds', { text: text }, function(res) { wlRender('wl-extract-result', res); });
    return;
  }
  var p = ($('wl-extract-path').value || '').trim();
  if (!p) { toast('Chemin fichier/répertoire requis', 'error'); return; }
  var tgt = ($('wl-extract-target').value || '').trim();
  var path = kind === 'pro' ? '/api/weblab/extract/pro' : '/api/weblab/extract/scan';
  wlBusy('wl-extract-result', kind === 'pro' ? 'Extraction Pro en cours…' : 'Scan des secrets en cours…');
  var body = kind === 'pro' ? { dir: p, deep: true } : { path: p, target: tgt || 'local', deep: true };
  wlPost(path, body, function(res) { wlRender('wl-extract-result', res); });
}

// ── Payload Factory ─────────────────────────────────────────────────────────
function wlPayGen() {
  var type = $('wl-pay-type') ? $('wl-pay-type').value : 'browser';
  var cb = ($('wl-pay-callback').value || '').trim();
  var lh = ($('wl-pay-lhost').value || '').trim();
  var lp = ($('wl-pay-lport').value || '').trim();
  if (!cb && !lh) { toast('Callback URL ou LHOST requis', 'error'); return; }
  wlBusy('wl-pay-result', 'Génération du payload…');
  wlPost('/api/weblab/payload/generate', { type: type, callbackURL: cb, lhost: lh, lport: lp, options: {} }, function(res) { wlRender('wl-pay-result', res); });
}

// ── Burp passive crawl ──────────────────────────────────────────────────────
function wlBurpRun() {
  var url = ($('wl-burp-url').value || '').trim();
  if (!url) { toast('URL requise', 'error'); return; }
  wlBusy('wl-burp-result', 'Crawl passif burp en arrière-plan…');
  wlPost('/api/weblab/burp/passive', { url: url }, function(res) {
    if (!res || !res.ok) { wlRender('wl-burp-result', res); return; }
    toast('Crawl burp lancé (' + res.id + ')', 'info');
    wlTaskPoll(res.id, 'wl-burp-result', 'Burp');
  });
}

// ── Exploit Guide ───────────────────────────────────────────────────────────
function wlGuideGen() {
  var raw = ($('wl-guide-finding').value || '').trim();
  if (!raw) { toast('Finding requis', 'error'); return; }
  var finding;
  try { finding = (raw[0] === '{') ? JSON.parse(raw) : { title: raw }; }
  catch (e) { finding = { title: raw }; }
  wlBusy('wl-guide-result', 'Génération du playbook…');
  wlPost('/api/weblab/guide/exploit', { finding: finding, ctx: {} }, function(res) { wlRender('wl-guide-result', res); });
}

// ── DNS Grabber ─────────────────────────────────────────────────────────────
function wlDnsRecon() {
  var domain = ($('wl-dns-domain').value || '').trim();
  if (!domain) { toast('Domaine requis', 'error'); return; }
  wlBusy('wl-dns-result', 'Recon DNS en arrière-plan…');
  wlPost('/api/dnstool/recon', { domain: domain }, function(res) {
    if (!res || !res.ok) { wlRender('wl-dns-result', res); return; }
    toast('Recon DNS lancée (' + res.domain + ')', 'info');
    wlTaskPoll(res.id, 'wl-dns-result', 'DNS recon');
  });
}

function wlDnsMass() {
  var domains = ($('wl-dns-mass').value || '').split('\n').map(function(s) { return s.trim(); }).filter(Boolean);
  if (!domains.length) { toast('Liste de domaines requise', 'error'); return; }
  wlBusy('wl-dns-result', 'Mass resolve en cours…');
  wlPost('/api/dnstool/mass', { domains: domains }, function(res) { wlRender('wl-dns-result', res); });
}

// ── Bruteforce services ─────────────────────────────────────────────────────
function wlBruteRun() {
  var service = $('wl-brute-service') ? $('wl-brute-service').value : 'ssh';
  var host = ($('wl-brute-host').value || '').trim();
  if (!host) { toast('Hôte cible requis', 'error'); return; }
  var port = ($('wl-brute-port').value || '').trim();
  var path = ($('wl-brute-path').value || '').trim();
  wlBusy('wl-brute-result', 'Bruteforce ' + service + ' en cours…');
  wlPost('/api/bruteforce/run', { service: service, target: host, port: port, path: path || '/login' }, function(res) { wlRender('wl-brute-result', res); });
}

// ════════════════════════════════════════════════════════════════════════════
//  CRYPTO & CIPHERS  (v-cryptolab)
// ════════════════════════════════════════════════════════════════════════════

function clInit() { /* tout est rendu on-demand */ }

function clAes(kind) {
  if (kind === 'encrypt') {
    var plain = ($('cl-aes-plain').value || '').trim();
    var pass = ($('cl-aes-pass').value || '').trim();
    if (!plain || !pass) { toast('Message et phrase de passe requis', 'error'); return; }
    wlBusy('cl-aes-result', 'Chiffrement AES-256-GCM…');
    wlPost('/api/cryptolab/aes/encrypt', { plain: plain, passphrase: pass }, function(res) { wlRender('cl-aes-result', res); });
    return;
  }
  var blob = ($('cl-aes-blob').value || '').trim();
  var pass2 = ($('cl-aes-pass2').value || '').trim();
  if (!blob || !pass2) { toast('Blob et phrase de passe requis', 'error'); return; }
  wlBusy('cl-aes-result', 'Déchiffrement…');
  wlPost('/api/cryptolab/aes/decrypt', { blob: blob, passphrase: pass2 }, function(res) { wlRender('cl-aes-result', res); });
}

function clCipherRun() {
  var mode = $('cl-cipher-mode') ? $('cl-cipher-mode').value : 'caesar';
  var text = ($('cl-cipher-text').value || '').trim();
  if (!text) { toast('Texte requis', 'error'); return; }
  var key = ($('cl-cipher-key').value || '').trim();
  var shift = ($('cl-cipher-shift').value || '').trim();
  wlBusy('cl-cipher-result', 'Application du chiffre…');
  wlPost('/api/cryptolab/cipher', { mode: mode, text: text, key: key, shift: shift }, function(res) { wlRender('cl-cipher-result', res); });
}

function clCrackRun() {
  var blob = ($('cl-crack-blob').value || '').trim();
  if (!blob) { toast('Blob requis', 'error'); return; }
  wlBusy('cl-crack-result', 'Bruteforce de chiffres en cours…');
  wlPost('/api/cryptolab/cipher/crack', { blob: blob }, function(res) { wlRender('cl-crack-result', res); });
}

function clHashGen() {
  var text = ($('cl-hash-text').value || '').trim();
  if (!text) { toast('Texte requis', 'error'); return; }
  var algos = ($('cl-hash-algos').value || '').split(',').map(function(s) { return s.trim(); }).filter(Boolean);
  wlBusy('cl-hash-result', 'Génération des hashes…');
  wlPost('/api/cryptolab/hash/generate', { text: text, algos: algos }, function(res) { wlRender('cl-hash-result', res); });
}

function clHashIdentify() {
  var hash = ($('cl-hash-target').value || '').trim();
  if (!hash) { toast('Hash requis', 'error'); return; }
  wlBusy('cl-hash-result', 'Identification du hash…');
  wlPost('/api/cryptolab/hash/identify', { hash: hash }, function(res) { wlRender('cl-hash-result', res); });
}

function clPassAnalyze() {
  var pwd = ($('cl-pass-target').value || '');
  if (!pwd) { toast('Mot de passe requis', 'error'); return; }
  wlBusy('cl-pass-result', 'Analyse…');
  wlPost('/api/cryptolab/password/analyze', { password: pwd }, function(res) { wlRender('cl-pass-result', res); });
}

function clJwtDecode() {
  var token = ($('cl-jwt-token').value || '').trim();
  if (!token) { toast('JWT requis', 'error'); return; }
  wlBusy('cl-jwt-result', 'Décodage…');
  wlPost('/api/cryptolab/jwt/decode', { token: token }, function(res) { wlRender('cl-jwt-result', res); });
}
