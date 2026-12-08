'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// OMNI Vuln Research — service de recherche multi-sources
// ═══════════════════════════════════════════════════════════════════════════
// Agrège NVD, OSV, GitHub Security Advisories, Exploit-DB, et la base CVE
// locale pour répondre à une question de recherche en un appel.
// Expose /api/research/*.
// ═══════════════════════════════════════════════════════════════════════════

const https = require('https');
const cveDb = require('./cve-database');

function httpGet(hostname, path, headers = {}) {
  return new Promise((resolve) => {
    const req = https.request({ hostname, path, method: 'GET', headers }, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data) }); }
        catch (e) { resolve({ status: res.statusCode, body: data }); }
      });
    });
    req.on('error', (e) => resolve({ error: e.message }));
    req.setTimeout(12000, () => { req.destroy(); resolve({ error: 'timeout' }); });
    req.end();
  });
}

// ─── NVD — base CVE officielle ────────────────────────────────────────────
async function nvdSearch(query) {
  const key = process.env.NVD_API_KEY;
  const path = `/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=20`;
  const res = await httpGet('services.nvd.nist.gov', path, key ? { apiKey: key } : {});
  if (res.error || !res.body) return { source: 'nvd', error: res.error || 'no-body', items: [] };
  const vulns = ((res.body && res.body.vulnerabilities) || []).map(v => {
    const c = v.cve || {};
    const m = (c.metrics && (c.metrics.cvssMetricV31 || c.metrics.cvssMetricV30 || c.metrics.cvssMetricV2)) || [];
    const base = m[0] && (m[0].cvssData || {});
    return {
      cve: c.id,
      description: (c.descriptions && c.descriptions[0] && c.descriptions[0].value) || '',
      cvss: base.baseScore || null,
      severity: base.baseSeverity || null,
      vector: base.vectorString || null,
      published: c.published,
      refs: (c.references || []).slice(0, 5).map(r => r.url)
    };
  });
  return { source: 'nvd', count: vulns.length, items: vulns };
}

// ─── OSV — base Google (open source) ──────────────────────────────────────
async function osvSearch(packageName, ecosystem = 'npm') {
  const payload = JSON.stringify({ package: { name: packageName, ecosystem } });
  return new Promise((resolve) => {
    const req = https.request({
      hostname: 'api.osv.dev', path: '/v1/query', method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
    }, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try {
          const body = JSON.parse(data);
          const items = (body.vulns || []).map(v => ({
            id: v.id, summary: v.summary, published: v.published,
            severity: (v.severity && v.severity[0] && v.severity[0].score) || null,
            aliases: v.aliases || [], refs: (v.references || []).slice(0, 5).map(r => r.url)
          }));
          resolve({ source: 'osv', count: items.length, items });
        } catch (e) { resolve({ source: 'osv', error: 'parse', items: [] }); }
      });
    });
    req.on('error', (e) => resolve({ source: 'osv', error: e.message, items: [] }));
    req.setTimeout(10000, () => { req.destroy(); resolve({ source: 'osv', error: 'timeout', items: [] }); });
    req.write(payload); req.end();
  });
}

// ─── GitHub Security Advisories ───────────────────────────────────────────
async function ghsaSearch(query) {
  const path = `/advisories?q=${encodeURIComponent(query)}&per_page=20`;
  const token = process.env.GITHUB_TOKEN;
  const headers = { 'User-Agent': 'OMNI-Vuln-Research', 'Accept': 'application/vnd.github+json' };
  if (token) headers['Authorization'] = 'Bearer ' + token;
  const res = await httpGet('api.github.com', path, headers);
  if (res.error || !res.body || !Array.isArray(res.body)) return { source: 'ghsa', error: res.error || 'bad-format', items: [] };
  const items = res.body.map(a => ({
    id: a.ghsa_id, cve: a.cve_id, summary: a.summary, severity: a.severity, cvss: a.cvss && a.cvss.score,
    published: a.published_at, refs: (a.references || []).slice(0, 5).map(r => r.url || r)
  }));
  return { source: 'ghsa', count: items.length, items };
}

// ─── Exploit-DB (via GitHub mirror API alternative) ───────────────────────
async function exploitDbSearch(query) {
  // Exploit-DB n'a pas d'API publique. On interroge le search GitHub du mirror.
  const path = `/search/code?q=${encodeURIComponent(query)}+repo:offensive-security/exploitdb&per_page=10`;
  const token = process.env.GITHUB_TOKEN;
  const headers = { 'User-Agent': 'OMNI-Vuln-Research', 'Accept': 'application/vnd.github+json' };
  if (token) headers['Authorization'] = 'Bearer ' + token;
  const res = await httpGet('api.github.com', path, headers);
  if (res.error || !res.body || !res.body.items) return { source: 'exploitdb', error: res.error || 'no-items', items: [] };
  const items = res.body.items.slice(0, 10).map(i => ({
    path: i.path, name: i.name, html_url: i.html_url, score: i.score
  }));
  return { source: 'exploitdb', count: items.length, items };
}

// ─── Recherche agrégée ────────────────────────────────────────────────────
async function research(query, { sources = ['local', 'nvd', 'ghsa'], ecosystem } = {}) {
  const tasks = [];
  const result = { query, timestamp: Date.now(), sources: {} };

  if (sources.includes('local')) {
    const items = cveDb.search(query);
    result.sources.local = { source: 'local', count: items.length, items: items.slice(0, 20) };
  }
  if (sources.includes('nvd')) tasks.push(nvdSearch(query).then(r => { result.sources.nvd = r; }));
  if (sources.includes('osv'))  tasks.push(osvSearch(query, ecosystem || 'npm').then(r => { result.sources.osv = r; }));
  if (sources.includes('ghsa')) tasks.push(ghsaSearch(query).then(r => { result.sources.ghsa = r; }));
  if (sources.includes('exploitdb')) tasks.push(exploitDbSearch(query).then(r => { result.sources.exploitdb = r; }));

  await Promise.allSettled(tasks);

  // Agrégation — union déduplication par CVE
  const union = new Map();
  Object.values(result.sources).forEach(src => {
    (src.items || []).forEach(it => {
      const key = it.cve || it.id || it.name;
      if (!key) return;
      if (!union.has(key)) union.set(key, { ...it, seenIn: [src.source] });
      else union.get(key).seenIn.push(src.source);
    });
  });
  result.aggregated = Array.from(union.values()).sort((a, b) => (b.cvss || 0) - (a.cvss || 0));
  result.summary = {
    total: result.aggregated.length,
    withPublicExploit: result.aggregated.filter(a => a.exploit && a.exploit.public).length,
    critical: result.aggregated.filter(a => a.severity === 'critical' || a.severity === 'CRITICAL').length,
    high: result.aggregated.filter(a => a.severity === 'high' || a.severity === 'HIGH').length
  };
  return result;
}

function registerRoutes(app) {
  app.get('/api/research', async (req) => research(
    (req.query && req.query.q) || '',
    { sources: ((req.query && req.query.src) || 'local,nvd,ghsa').split(','), ecosystem: req.query && req.query.ecosystem }
  ));
  app.get('/api/research/nvd', async (req) => nvdSearch((req.query && req.query.q) || ''));
  app.get('/api/research/osv', async (req) => osvSearch((req.query && req.query.q) || '', (req.query && req.query.ecosystem) || 'npm'));
  app.get('/api/research/ghsa', async (req) => ghsaSearch((req.query && req.query.q) || ''));
  app.get('/api/research/exploitdb', async (req) => exploitDbSearch((req.query && req.query.q) || ''));
  app.post('/api/research/multi', async (req) => research((req.body && req.body.query) || '', req.body || {}));
}

module.exports = { research, nvdSearch, osvSearch, ghsaSearch, exploitDbSearch, registerRoutes };
