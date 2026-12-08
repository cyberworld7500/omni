/**
 * OMNI Crypto Wallet Hunter v2.0 — Frontend Controller
 * Connects wallet UI in index.html to backend API routes
 */
(function() {
  'use strict';

  // ── State ──────────────────────────────────────────────────────────────
  var state = {
    scanId: null,
    scanning: false,
    results: null,
    logs: [],
    prices: {},
    sweepHistory: [],
    _ws: null,
  };

  // ── Helpers ────────────────────────────────────────────────────────────
  function $(id) { return document.getElementById(id); }
  function esc(s) { return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
  function fmtNum(n) { if (n == null || isNaN(n)) return '0'; return Number(n).toLocaleString('en', { maximumFractionDigits: 8 }); }
  function fmtUsd(n) { if (n == null || isNaN(n)) return '$0'; return '$' + Number(n).toLocaleString('en', { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }
  function fmtAddr(addr) { if (!addr) return '--'; return addr.length > 20 ? addr.substring(0, 10) + '...' + addr.substring(addr.length - 6) : addr; }
  function fmtTime(ts) { return new Date(ts || Date.now()).toLocaleTimeString('fr', { hour12: false }); }
  function chainBadge(c) {
    var colors = { btc: '#f7931a', eth: '#627eea', sol: '#9945ff', ltc: '#b8b8b8', doge: '#c2a633', xmr: '#ff6600' };
    return '<span style="display:inline-block;padding:1px 8px;border-radius:10px;font-size:9px;font-weight:700;background:' + (colors[c] || '#555') + '20;color:' + (colors[c] || '#555') + ';border:1px solid ' + (colors[c] || '#555') + '40">' + c.toUpperCase() + '</span>';
  }

  // ── API Client ─────────────────────────────────────────────────────────
  var API = {
    scan: function(path, opts) {
      return fetch('/api/wallet/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: path, deepScan: opts.deepScan !== false, chains: opts.chains || null })
      }).then(function(r) { return r.json(); });
    },
    status: function() {
      return fetch('/api/wallet/status').then(function(r) { return r.json(); });
    },
    prices: function() {
      return fetch('/api/wallet/prices').then(function(r) { return r.json(); });
    },
    checkBalance: function(chain, address) {
      return fetch('/api/wallet/check-balance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chain: chain, address: address })
      }).then(function(r) { return r.json(); });
    },
    verifyKey: function(key) {
      return fetch('/api/wallet/verify-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: key })
      }).then(function(r) { return r.json(); });
    },
    validateSeed: function(phrase) {
      return fetch('/api/wallet/validate-seed', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phrase: phrase })
      }).then(function(r) { return r.json(); });
    },
    sweep: function(keys, dest, dryRun) {
      return fetch('/api/wallet/sweep', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ keys: keys, destination: dest, dryRun: dryRun !== false })
      }).then(function(r) { return r.json(); });
    },
  };

  // ── Logging ────────────────────────────────────────────────────────────
  function addLog(msg, level) {
    level = level || 'info';
    state.logs.push({ time: Date.now(), message: msg, level: level });
    if (state.logs.length > 500) state.logs.shift();
    renderLogs();
  }

  function renderLogs() {
    var c = $('wl-term');
    if (!c) return;
    c.innerHTML = state.logs.slice(-200).map(function(e) {
      var cls = e.level === 'error' ? 'l-err' : e.level === 'warn' ? 'l-warn' : e.level === 'success' ? 'l-ok' : '';
      return '<div class="t-line ' + cls + '"><span class="t-time">' + fmtTime(e.time) + '</span><span class="t-lvl l-info">' + e.level.toUpperCase() + '</span><span class="t-msg">' + esc(e.message) + '</span></div>';
    }).join('');
    c.scrollTop = c.scrollHeight;
  }

  // ── Scan ───────────────────────────────────────────────────────────────
  function getEnabledChains() {
    var chains = [];
    if ($('wl-btc') && $('wl-btc').checked) chains.push('btc');
    if ($('wl-eth') && $('wl-eth').checked) chains.push('eth');
    if ($('wl-sol') && $('wl-sol').checked) chains.push('sol');
    if ($('wl-xmr') && $('wl-xmr').checked) chains.push('xmr');
    if ($('wl-ltc') && $('wl-ltc').checked) chains.push('ltc');
    if ($('wl-doge') && $('wl-doge').checked) chains.push('doge');
    return chains;
  }

  function getScanPath() {
    var source = $('wl-source');
    if (source && source.value === 'manual') {
      return ($('wl-path') && $('wl-path').value.trim()) || null;
    }
    // Try to find latest MassCrack loot directory
    return null; // Will show prompt
  }

  function startScan() {
    if (state.scanning) return;
    var path = getScanPath();
    var pathInput = $('wl-path');

    if (!path) {
      // Try to use the output/masscrack directory if it exists
      path = '/home/mass/pentest/omni/output';
      if (pathInput && pathInput.value.trim()) path = pathInput.value.trim();
    }

    if (!path || !path.trim()) {
      addLog('No scan path specified. Enter a path or select "Manual Path"', 'error');
      return;
    }

    state.scanning = true;
    state.results = null;
    state.logs = [];
    $('btn-wl-scan').disabled = true;
    $('btn-wl-stop').disabled = false;

    addLog('Starting wallet scan: ' + path, 'info');
    renderLogs();

    API.scan(path.trim(), {
      deepScan: $('wl-deep') ? $('wl-deep').checked : true,
      chains: getEnabledChains(),
    }).then(function(data) {
      state.scanning = false;
      $('btn-wl-scan').disabled = false;
      $('btn-wl-stop').disabled = true;

      if (data.error) {
        addLog('Scan error: ' + data.error, 'error');
        return;
      }

      state.results = data;
      state.scanId = data.scanId;
      addLog('Scan complete: ' + (data.summary ? data.summary.totalWallets : 0) + ' wallets found, ' +
        (data.summary ? data.summary.hotWallets : 0) + ' hot', 'success');
      updateKPI(data.summary);
      renderResultsTable(data);
      renderHotWallets(data);
      renderPrivateKeys(data);
      renderSweepTab(data);
    }).catch(function(err) {
      state.scanning = false;
      $('btn-wl-scan').disabled = false;
      $('btn-wl-stop').disabled = true;
      addLog('Scan failed: ' + (err.message || err), 'error');
    });
  }

  function stopScan() {
    state.scanning = false;
    $('btn-wl-scan').disabled = false;
    $('btn-wl-stop').disabled = true;
    addLog('Scan stopped by user', 'warn');
  }

  // ── KPI updates ─────────────────────────────────────────────────────────
  function updateKPI(summary) {
    if (!summary) return;
    var el = $('wl-total'); if (el) el.textContent = summary.totalWallets || 0;
    var el2 = $('wl-hot'); if (el2) el2.textContent = summary.hotWallets || 0;
    var el3 = $('wl-cold'); if (el3) el3.textContent = summary.coldWallets || 0;
    var el4 = $('wl-value'); if (el4) el4.textContent = fmtUsd(summary.totalValueUsd);
    var el5 = $('wl-sweepable'); if (el5) el5.textContent = summary.sweepableKeys || 0;
  }

  // ── Results Table ──────────────────────────────────────────────────────
  function renderResultsTable(data) {
    var tbody = $('wl-results-body');
    if (!tbody) return;
    var verified = data.verified || [];
    if (verified.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No results to display</td></tr>';
      return;
    }
    tbody.innerHTML = verified.map(function(v, i) {
      var status = v.success && v.balance > 0 ? '<span class="badge badge-high">HOT</span>' :
        v.success && v.balance === 0 ? '<span class="badge badge-info">EMPTY</span>' :
        '<span class="badge badge-critical">FAIL</span>';
      return '<tr><td>' + (i + 1) + '</td><td>' + chainBadge(v.chain) + '</td><td style="font-family:var(--mono);font-size:10px">' +
        esc(fmtAddr(v.address)) + '</td><td>' + fmtNum(v.balance) + '</td><td>' + fmtUsd(v.valueUsd) +
        '</td><td>' + status + '</td><td><button class="btn btn-ghost btn-xs" onclick="WalletView.checkAddrBalance(\'' +
        esc(v.chain) + '\', \'' + esc(v.address) + '\')">Check</button></td></tr>';
    }).join('');
  }

  // ── Hot Wallets Tab ────────────────────────────────────────────────────
  function renderHotWallets(data) {
    var c = $('wl-hot-list');
    if (!c) return;
    var hot = (data.verified || []).filter(function(v) { return v.success && v.balance > 0; });
    if (hot.length === 0) {
      c.innerHTML = '<div class="empty-state">No hot wallets found</div>';
      return;
    }
    c.innerHTML = hot.map(function(v) {
      return '<div style="padding:10px 12px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center">' +
        '<div>' + chainBadge(v.chain) + ' <span style="font-family:var(--mono);font-size:11px;color:var(--fg);margin-left:6px">' +
        esc(fmtAddr(v.address)) + '</span></div>' +
        '<div style="text-align:right"><div style="font-weight:700;color:var(--neon-green)">' + fmtNum(v.balance) + '</div>' +
        '<div style="font-size:10px;color:var(--dim)">' + fmtUsd(v.valueUsd) + '</div></div></div>';
    }).join('');
  }

  // ── Private Keys Tab ──────────────────────────────────────────────────
  function renderPrivateKeys(data) {
    var c = $('wl-keys-list');
    if (!c) return;
    var keys = data.validatedKeys || [];
    if (keys.length === 0) {
      c.innerHTML = '<div class="empty-state">No private keys found</div>';
      return;
    }
    c.innerHTML = keys.map(function(k) {
      var col = k.valid ? 'var(--green)' : 'var(--danger)';
      return '<div style="padding:8px 12px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center">' +
        '<div><div style="font-family:var(--mono);font-size:10px;color:' + col + '">' +
        esc(k.value.substring(0, 20)) + '...</div>' +
        '<div style="font-size:9px;color:var(--dim)">' + esc(k.type || '') + ' | ' + (k.chain || '?') +
        (k.derivedAddress ? ' | → ' + esc(fmtAddr(k.derivedAddress)) : '') + '</div></div>' +
        '<div><span class="badge ' + (k.valid ? 'badge-success' : 'badge-critical') + '">' +
        (k.valid ? 'VALID' : 'INVALID') + '</span></div></div>';
    }).join('');
  }

  // ── Sweep Tab ──────────────────────────────────────────────────────────
  function renderSweepTab(data) {
    // Just update sweepable count
    updateKPI(data.summary);
  }

  // ── Single Address Check ───────────────────────────────────────────────
  window.WalletView = window.WalletView || {};
  WalletView.checkAddrBalance = function(chain, address) {
    var chainDisplay = prompt('Chain (btc/eth/sol/ltc/doge):', chain || 'btc');
    if (!chainDisplay) return;
    var addrDisplay = prompt('Address:', address || '');
    if (!addrDisplay) return;

    addLog('Checking ' + chainDisplay + ' address: ' + addrDisplay, 'info');
    API.checkBalance(chainDisplay.trim(), addrDisplay.trim()).then(function(data) {
      if (data.error) { addLog('Check failed: ' + data.error, 'error'); return; }
      var msg = data.chain.toUpperCase() + ' ' + fmtAddr(data.address) + ': ' + fmtNum(data.balance) + ' (' + fmtUsd(data.valueUsd) + ')';
      if (data.tokens && data.tokens.length > 0) {
        msg += ' | Tokens: ' + data.tokens.map(function(t) { return t.symbol + ' ' + fmtNum(t.balance); }).join(', ');
      }
      addLog(msg, data.balance > 0 ? 'success' : 'info');
    }).catch(function(e) { addLog('API error: ' + e.message, 'error'); });
  };

  WalletView.convertKey = function() {
    var key = prompt('Enter private key (hex or WIF):');
    if (!key) return;
    addLog('Verifying key...', 'info');
    API.verifyKey(key.trim()).then(function(data) {
      if (data.valid) {
        var msg = 'Valid key! Derived ETH: ' + (data.derivedAddress || 'N/A') + ' | WIF: ' + data.isWIF;
        addLog(msg, 'success');
        alert('VALID KEY\n' + msg);
      } else {
        addLog('Invalid private key format', 'error');
        alert('Invalid private key. Must be 64-char hex or WIF format.');
      }
    }).catch(function(e) { addLog('Error: ' + e.message, 'error'); });
  };

  WalletView.exploreSeed = function() {
    var phrase = prompt('Paste seed phrase (12-24 BIP39 words):');
    if (!phrase) return;
    addLog('Validating seed phrase (' + phrase.split(/\s+/).length + ' words)...', 'info');
    API.validateSeed(phrase.trim()).then(function(data) {
      if (data.valid) {
        addLog('Valid BIP39 seed phrase! Entropy: ' + (data.entropy || '').substring(0, 16) + '...', 'success');
        alert('VALID BIP39 seed phrase ✓\nWord count: ' + data.wordCount + '\nEntropy: ' + (data.entropy || 'N/A'));
      } else {
        addLog('Invalid seed phrase: ' + (data.error || 'checksum failed'), 'error');
        alert('INVALID seed phrase: ' + (data.error || 'BIP39 checksum failed'));
      }
    }).catch(function(e) { addLog('Error: ' + e.message, 'error'); });
  };

  // ── Export ─────────────────────────────────────────────────────────────
  WalletView.exportJSON = function() {
    if (!state.results) { addLog('No results to export', 'warn'); return; }
    var blob = new Blob([JSON.stringify(state.results, null, 2)], { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'wallet_scan_' + (state.scanId || Date.now()) + '.json';
    a.click();
    URL.revokeObjectURL(a.href);
    addLog('Exported JSON', 'success');
  };

  WalletView.exportCSV = function() {
    if (!state.results) { addLog('No results to export', 'warn'); return; }
    var verified = state.results.verified || [];
    if (verified.length === 0) { addLog('No verified addresses to export', 'warn'); return; }
    var csv = 'Chain,Address,Balance,ValueUSD,Source,Success\n';
    verified.forEach(function(v) { csv += '"' + v.chain + '","' + v.address + '",' + (v.balance ?? '') + ',' + (v.valueUsd ?? 0) + ',"' + (v.source || '') + '","' + (!!v.success) + '"\n'; });
    var blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'wallet_scan_' + (state.scanId || Date.now()) + '.csv';
    a.click();
    URL.revokeObjectURL(a.href);
    addLog('Exported CSV (' + verified.length + ' rows)', 'success');
  };

  // ── Sweep Execution ────────────────────────────────────────────────────
  function executeSweep(dryRun) {
    var dest = $('wl-sweep-dest');
    var minVal = $('wl-sweep-min');
    if (!dryRun && (!dest || !dest.value.trim())) {
      addLog('Enter a destination address for live sweep', 'error');
      return;
    }
    if (!state.results || !state.results.sweepableKeys || state.results.sweepableKeys.length === 0) {
      addLog('No sweepable keys found', 'warn');
      return;
    }

    var keys = state.results.sweepableKeys.map(function(k) {
      return { privateKey: k.value, chain: k.chain || 'eth' };
    });

    addLog('Starting ' + (dryRun ? 'DRY RUN' : 'LIVE') + ' sweep of ' + keys.length + ' key(s)...', 'warn');
    API.sweep(keys, dest ? dest.value.trim() : '', dryRun).then(function(data) {
      if (data.error) { addLog('Sweep error: ' + data.error, 'error'); return; }
      var results = data.results || [];
      var successCount = results.filter(function(r) { return r.success; }).length;
      var sweepLog = $('wl-sweep-log');
      if (sweepLog) {
        sweepLog.innerHTML = results.map(function(r) {
          var col = r.success ? 'var(--neon-green)' : 'var(--danger)';
          return '<div style="padding:6px 8px;margin-bottom:4px;border-left:3px solid ' + col + ';background:rgba(0,0,0,0.2);border-radius:4px;font-size:10px">' +
            '<span style="color:' + col + ';font-weight:700">' + (r.success ? '✓' : '✗') + '</span> ' +
            (r.fromAddress ? esc(fmtAddr(r.fromAddress)) + ' → ' : '') +
            (r.txHash ? '<span style="color:var(--accent2)">TX: ' + esc(r.txHash.substring(0, 16)) + '...</span> ' : '') +
            (r.value ? fmtNum(r.value) : '') +
            (r.valueUsd ? ' (' + fmtUsd(r.valueUsd) + ')' : '') +
            (r.error ? ' — ' + esc(r.error) : '') + '</div>';
        }).join('');
      }
      addLog('Sweep ' + (dryRun ? 'dry run' : 'complete') + ': ' + successCount + '/' + results.length + ' succeeded', successCount > 0 ? 'success' : 'info');
    }).catch(function(e) { addLog('Sweep API error: ' + e.message, 'error'); });
  }

  // ── Tab Switching ──────────────────────────────────────────────────────
  // Restreint au conteneur .view local : n'affecte PAS les onglets wl-tab
  // de la vue Web Exploit Lab (v-weblab, même data-action).
  function switchTab(tab, btn) {
    var root = btn ? btn.closest('.view') : document.getElementById('v-wallets');
    if (!root) root = document;
    // Update tab buttons
    root.querySelectorAll('[data-action="wl-tab"]').forEach(function(b) {
      b.classList.toggle('active', b.getAttribute('data-tab') === tab);
    });
    // Show/hide tab content
    root.querySelectorAll('.wl-tab-content').forEach(function(c) {
      c.style.display = c.id === 'wl-tab-' + tab ? 'block' : 'none';
    });
  }

  // ── Event Handlers ─────────────────────────────────────────────────────
  function setupEventHandlers() {
    // Scan buttons
    var scanBtn = $('btn-wl-scan');
    if (scanBtn) scanBtn.addEventListener('click', startScan);

    var stopBtn = $('btn-wl-stop');
    if (stopBtn) stopBtn.addEventListener('click', stopScan);

    // Tab switching
    document.querySelectorAll('[data-action="wl-tab"]').forEach(function(btn) {
      btn.addEventListener('click', function() {
        switchTab(this.getAttribute('data-tab') || 'results', this);
      });
    });

    // Source selector
    var source = $('wl-source');
    var pathInput = $('wl-path');
    if (source && pathInput) {
      source.addEventListener('change', function() {
        pathInput.disabled = this.value === 'loot';
        if (this.value === 'loot') pathInput.value = '';
      });
    }

    // Quick actions
    document.querySelectorAll('[data-action="wl-check-balance"]').forEach(function(b) {
      b.addEventListener('click', function() { WalletView.checkAddrBalance('btc', ''); });
    });
    document.querySelectorAll('[data-action="wl-convert-key"]').forEach(function(b) {
      b.addEventListener('click', WalletView.convertKey);
    });
    document.querySelectorAll('[data-action="wl-seed-explore"]').forEach(function(b) {
      b.addEventListener('click', WalletView.exploreSeed);
    });
    document.querySelectorAll('[data-action="wl-export-json"]').forEach(function(b) {
      b.addEventListener('click', WalletView.exportJSON);
    });
    document.querySelectorAll('[data-action="wl-export-csv"]').forEach(function(b) {
      b.addEventListener('click', WalletView.exportCSV);
    });

    // Sweep
    var sweepBtn = $('btn-wl-sweep');
    if (sweepBtn) sweepBtn.addEventListener('click', function() { executeSweep(false); });
    var sweepDryBtn = $('btn-wl-sweep-dry');
    if (sweepDryBtn) sweepDryBtn.addEventListener('click', function() { executeSweep(true); });
  }

  // ── Initialisation ─────────────────────────────────────────────────────
  function init() {
    setupEventHandlers();
    addLog('Wallet Hunter v2.0 ready', 'info');

    // Fetch prices on load
    API.prices().then(function(d) {
      if (d.prices) {
        state.prices = d.prices;
        addLog('Live prices: BTC $' + (d.prices.btc || '?') + ' | ETH $' + (d.prices.eth || '?') + ' | SOL $' + (d.prices.sol || '?'), 'info');
      }
    }).catch(function() {});

    // Load last scan status
    API.status().then(function(d) {
      if (d.scans && d.scans.length > 0) {
        var last = d.scans[0];
        updateKPI(last);
        addLog('Last scan: ' + (last.source || 'unknown') + ' — ' + (last.totalWallets || 0) + ' wallets', 'info');
      }
    }).catch(function() {});
  }

  // Auto-init on DOM ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  // Public API (also used by app.js lifecycle)
  window.WalletView = {
    checkAddrBalance: WalletView.checkAddrBalance,
    convertKey: WalletView.convertKey,
    exploreSeed: WalletView.exploreSeed,
    exportJSON: WalletView.exportJSON,
    exportCSV: WalletView.exportCSV,
    startScan: startScan,
    stopScan: stopScan,
    switchTab: switchTab,
  };

})();