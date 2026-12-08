'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// OMNI Tool Health — audit santé de tous les modules + endpoints
// ═══════════════════════════════════════════════════════════════════════════
// Teste chaque module interne en appelant une méthode safe + mesure latence.
// Expose /api/tools/stats, /api/tools/health, /api/tools/audit.
// ═══════════════════════════════════════════════════════════════════════════

const fs = require('fs');
const path = require('path');

function nowMs() { return Date.now(); }

// ─── Liste des modules à auditer avec leur test ──────────────────────────
const AUDITS = [
  {
    id: 'xss-arsenal', label: 'XSS Arsenal',
    test: () => { const m = require('./xss-arsenal'); return { ok: !!m.stats, count: m.ARSENAL.length, info: m.stats() }; }
  },
  {
    id: 'cve-database', label: 'CVE Database',
    test: () => { const m = require('./cve-database'); return { ok: m.CVE_DB.length > 0, count: m.CVE_DB.length, info: m.stats() }; }
  },
  {
    id: 'pentest-knowledge', label: 'Pentest Knowledge Base',
    test: () => { const m = require('./pentest-knowledge'); return { ok: true, info: m.stats() }; }
  },
  {
    id: 'live-probe', label: 'Live Probe',
    test: () => { const m = require('./live-probe'); return { ok: typeof m.fullProbe === 'function' }; }
  },
  {
    id: 'senior-agents', label: 'Senior Agents',
    test: () => { const m = require('./senior-agents'); return { ok: !!m.AGENTS, count: Object.keys(m.AGENTS).length, personas: Object.keys(m.AGENTS) }; }
  },
  {
    id: 'mission-control', label: 'Mission Control',
    test: () => { const m = require('./mission-control'); return { ok: !!m.OBJECTIVES, objectives: m.OBJECTIVES.length, pairs: m.TOOL_PAIRS.length }; }
  },
  {
    id: 'report-clear', label: 'Report Clear v2',
    test: () => { const m = require('./report-clear'); return { ok: typeof m.buildReport === 'function' }; }
  },
  {
    id: 'vuln-research', label: 'Vuln Research',
    test: () => { const m = require('./vuln-research'); return { ok: typeof m.research === 'function', sources: ['nvd','osv','ghsa','exploitdb','local'] }; }
  },
  {
    id: 'tools-registry', label: 'Tools Registry',
    test: () => {
      const m = require('./tools-registry');
      const cat = m.catalog();
      return { ok: cat && cat.length > 0, count: cat ? cat.length : 0 };
    }
  },
  {
    id: 'arsenal-lab', label: 'Arsenal Lab (hashlab/crypto/tcp/web/cookie)',
    test: () => { const stat = fs.statSync(path.join(__dirname, 'arsenal-lab.js')); return { ok: stat.size > 0, size: stat.size }; }
  }
];

function runAudit() {
  const results = [];
  const t0 = nowMs();
  for (const a of AUDITS) {
    const start = nowMs();
    let r;
    try { r = a.test(); } catch (e) { r = { ok: false, error: e.message }; }
    results.push({
      id: a.id, label: a.label, ok: !!r.ok,
      elapsedMs: nowMs() - start,
      ...r
    });
  }
  const ok = results.filter(r => r.ok).length;
  return {
    totalMs: nowMs() - t0,
    modules: AUDITS.length,
    healthy: ok,
    unhealthy: AUDITS.length - ok,
    details: results
  };
}

// Inventaire disque : scanner /modules et chaque fichier
function moduleInventory() {
  const dir = path.join(__dirname);
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.js'));
  const inv = files.map(f => {
    const p = path.join(dir, f);
    const st = fs.statSync(p);
    let hasExports = false, lines = 0;
    try {
      const content = fs.readFileSync(p, 'utf8');
      lines = content.split('\n').length;
      hasExports = /module\.exports\s*=/.test(content);
    } catch {}
    return { file: f, sizeBytes: st.size, lines, mtime: st.mtime.toISOString(), hasExports };
  });
  return {
    total: inv.length,
    totalSize: inv.reduce((a, b) => a + b.sizeBytes, 0),
    totalLines: inv.reduce((a, b) => a + b.lines, 0),
    withExports: inv.filter(x => x.hasExports).length,
    files: inv.sort((a, b) => b.sizeBytes - a.sizeBytes)
  };
}

function stats() {
  const audit = runAudit();
  return {
    modules_audited: audit.modules,
    healthy: audit.healthy,
    unhealthy: audit.unhealthy,
    audit_ms: audit.totalMs,
    total_files_disk: moduleInventory().total
  };
}

function registerRoutes(app) {
  app.get('/api/tools/stats', async () => stats());
  app.get('/api/tools/health', async () => runAudit());
  app.get('/api/tools/audit', async () => runAudit());
  app.get('/api/tools/inventory', async () => moduleInventory());
}

module.exports = { runAudit, moduleInventory, stats, registerRoutes };
