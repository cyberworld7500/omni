#!/usr/bin/env node
/**
 * GUI Tools Bridge — Agrégateur fonctionnel "couteau suisse"
 *
 * Câble dans la GUI (omni-gui.js) les modules pentest présents dans
 * ./modules/ mais jamais exposés en routes HTTP :
 *
 *   /api/weblab/*   → Web Exploit Lab (XSS, SQLi, IDOR, GraphQL, Fuzz,
 *                      JWT, Config Hunter, Data/Secrets Extractor,
 *                      Payload Factory, Burp passive, Exploit Guide)
 *   /api/cryptolab/* → Crypto & Ciphers (AES clé, chiffres classiques,
 *                      crack simple, cookie/JWT decode, hash studio,
 *                      analyse mots de passe)
 *   /api/dnstool/*  → DNS Grabber (recon complète records + zone transfer)
 *   /api/bruteforce/* → Bruteforce services (hydra: ssh, ftp, http-post)
 *
 * SÉCURITÉ : toute entrée cible est sanitizée (cf. sanitize*), les
 * commandes externes sont lancées via spawn (jamais de shell -c avec
 * interpolation directe), et chaque tâche est tracée dans un registre
 * avec diffusion WebSocket (types weblab-log / cryptolog / dnstool-log).
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

// ── Sanitizers (mêmes règles que omni-gui.js) ───────────────────────────────
function sanitizeTarget(input) {
  if (!input || typeof input !== 'string') return null;
  const cleaned = input.trim().replace(/^https?:\/\//i, '').split('/')[0].slice(0, 255);
  const re = /^(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\d{1,3}(\.\d{1,3}){3})(:\d{1,5})?$/;
  if (!re.test(cleaned)) return null;
  return cleaned;
}

function sanitizeUrl(input) {
  if (!input || typeof input !== 'string' || input.length > 2048) return null;
  try { const u = new URL(input); return u.href.slice(0, 2048); } catch { return null; }
}

function sanitizeShell(input) {
  if (!input || typeof input !== 'string') return '';
  return input.replace(/[;&|`$(){}[\]<>!#~*?\\'"]/g, '').slice(0, 255);
}

// Registre des tâches de fond (scan XSS mass, SQLi chain, DNS recon…)
// Chaque tâche a la forme { id, kind, status, startedAt, logs[], result|null, error|null }
const tasks = new Map();

function now() { return Date.now(); }

function task(id, kind) {
  const t = { id, kind, status: 'running', startedAt: now(), logs: [], result: null, error: null };
  tasks.set(id, t);
  return t;
}

function taskDone(id, result) { const t = tasks.get(id); if (t) { t.status = 'done'; t.result = result; } }
function taskFail(id, error) { const t = tasks.get(id); if (t) { t.status = 'error'; t.error = String(error.message || error); } }

/**
 * Enregistre toutes les routes du bridge dans l'instance fastify.
 * @param {import('fastify').FastifyInstance} fastify
 * @param {object} opts — { broadcast, outputDir, uploadDir, wordlistDir }
 */
function initBridge(fastify, opts = {}) {
  const OUTPUT = opts.outputDir || path.resolve(__dirname, '..', 'output');
  const UPLOAD = opts.uploadDir || path.resolve(__dirname, '..', 'uploads');
  const WORDS = opts.wordlistDir || path.resolve(__dirname, '..', 'wordlists');
  const broadcast = opts.broadcast || (() => {});
  [OUTPUT, UPLOAD].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });

  const logTask = (id, message, type) => {
    const t = tasks.get(id);
    if (t) { t.logs.push({ time: now(), message }); if (t.logs.length > 400) t.logs.splice(0, t.logs.length - 400); }
    broadcast({ type: type || 'weblab-log', taskId: id, message });
  };

  const ensureHttp = (u) => (/^https?:\/\//i.test(u) ? u : 'http://' + u);

  // ────────────────────────────────────────────────────────────────────────
  //  WEB EXPLOIT LAB   (/api/weblab/*)
  // ────────────────────────────────────────────────────────────────────────

  // �status des tâches web en cours / terminées
  fastify.get('/api/weblab/state', async () => {
    const list = Array.from(tasks.values())
      .filter(t => ['xss', 'sqli', 'fuzz', 'dns', 'burp'].includes(t.kind))
      .map(t => ({ id: t.id, kind: t.kind, status: t.status, startedAt: t.startedAt, logs: t.logs.slice(-30) }));
    return { ok: true, tasks: list };
  });

  fastify.get('/api/weblab/task/:id', async (req, reply) => {
    const t = tasks.get(req.params.id);
    if (!t) return reply.code(404).send({ ok: false, error: 'Task not found' });
    return { ok: true, task: t };
  });

  fastify.post('/api/weblab/task/:id/stop', async (req) => {
    const t = tasks.get(req.params.id);
    if (t && t.proc) { try { t.proc.kill('SIGKILL'); } catch {} t.status = 'stopped'; }
    return { ok: true };
  });

  // ── XSS ────────────────────────────────────────────────────────────────
  fastify.post('/api/weblab/xss/scan', async (req, reply) => {
    const { url, crawl, blindPayload } = req.body || {};
    const u = sanitizeUrl(url);
    if (!u) return reply.code(400).send({ ok: false, error: 'URL cible invalide' });
    try {
      const XSSHunter = require('./xss-hunter');
      const hunter = new XSSHunter(path.join(OUTPUT, 'xss'));
      const res = await hunter.scanSingle(u, crawl === true, sanitizeShell(blindPayload || ''));
      return { ok: true, url: u, findings: res.findings || [], manual: res.manual || [], domSinks: res.domSinks || [], blindPayloads: res.blindPayloads || [], report: res.report };
    } catch (e) { return reply.code(500).send({ ok: false, error: e.message }); }
  });

  fastify.post('/api/weblab/xss/mass', async (req) => {
    const { urls, blindPayload } = req.body || {};
    if (!Array.isArray(urls) || !urls.length) return { ok: false, error: 'Liste d\'URLs requise' };
    const clean = urls.map(sanitizeUrl).filter(Boolean).slice(0, 100);
    if (!clean.length) return { ok: false, error: 'Aucune URL valide' };
    const id = 'xss_' + now().toString(36);
    const t = task(id, 'xss');
    const listFile = path.join(UPLOAD, 'xss_' + id + '.txt');
    fs.writeFileSync(listFile, clean.join('\n'));
    // background (délibérément asynchrone pour ne pas bloquer l'UI)
    setImmediate(async () => {
      try {
        const XSSHunter = require('./xss-hunter');
        const hunter = new XSSHunter(path.join(OUTPUT, 'xss'));
        const res = await hunter.massScan(listFile, sanitizeShell(blindPayload || ''));
        // massScan retourne directement le tableau de findings (pas {allFindings})
        const findings = Array.isArray(res) ? res : (res.allFindings || res.findings || []);
        taskDone(id, { findings, count: findings.length });
        broadcast({ type: 'weblab-done', taskId: id, kind: 'xss', count: (res.allFindings || []).length });
      } catch (e) { console.error('[weblab] xss/mass échoué:', (e && e.stack) || e); taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id, count: clean.length };
  });

  fastify.post('/api/weblab/xss/js', async (req) => {
    const { url } = req.body || {};
    const u = sanitizeUrl(url);
    if (!u) return { ok: false, error: 'URL cible invalide' };
    try {
      const XSSHunter = require('./xss-hunter');
      const hunter = new XSSHunter(path.join(OUTPUT, 'xss'));
      const files = await hunter.extractJSFiles(u);
      return { ok: true, url: u, files };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── SQLi ────────────────────────────────────────────────────────────────
  fastify.post('/api/weblab/sqli/detect', async (req) => {
    const { target, proxy, level, risk, timeout } = req.body || {};
    const tgt = sanitizeTarget(target);
    if (!tgt) return { ok: false, error: 'Cible invalide' };
    const id = 'sqli_' + now().toString(36);
    const t = task(id, 'sqli');
    setImmediate(async () => {
      try {
        const SQLiPro = require('./sqli-dumper-pro');
        const dumper = new SQLiPro({ outputDir: path.join(OUTPUT, 'sqli') });
        dumper._progress = (m) => logTask(id, m, 'weblab-log');
        const res = await dumper.detectSQLi(tgt, proxy || null);
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'sqli', vulnerable: res.vulnerable || false });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id };
  });

  fastify.post('/api/weblab/sqli/dump', async (req) => {
    const { target, proxy } = req.body || {};
    const tgt = sanitizeTarget(target);
    if (!tgt) return { ok: false, error: 'Cible invalide' };
    const id = 'sqli_' + now().toString(36);
    const t = task(id, 'sqli');
    setImmediate(async () => {
      try {
        const SQLiPro = require('./sqli-dumper-pro');
        const dumper = new SQLiPro({ outputDir: path.join(OUTPUT, 'sqli') });
        dumper._progress = (m) => logTask(id, m, 'weblab-log');
        const res = await dumper.dumpAll(tgt, proxy || null);
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'sqli', databases: res.databases ? res.databases.length : 0 });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id };
  });

  fastify.post('/api/weblab/sqli/chain', async (req) => {
    const { target, proxy } = req.body || {};
    const tgt = sanitizeTarget(target);
    if (!tgt) return { ok: false, error: 'Cible invalide' };
    const id = 'sqli_' + now().toString(36);
    const t = task(id, 'sqli');
    setImmediate(async () => {
      try {
        const SQLiPro = require('./sqli-dumper-pro');
        const dumper = new SQLiPro({ outputDir: path.join(OUTPUT, 'sqli') });
        dumper._progress = (m) => logTask(id, m, 'weblab-log');
        const res = await dumper.fullChain(tgt, proxy || null);
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'sqli', dbs: res.summary ? res.summary.databases : undefined });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id };
  });

  // ── IDOR ────────────────────────────────────────────────────────────────
  fastify.post('/api/weblab/idor/scan', async (req) => {
    const { baseUrl, endpoints, headers, cookie } = req.body || {};
    if (!baseUrl) return { ok: false, error: 'baseUrl requis' };
    const bs = sanitizeUrl(baseUrl);
    if (!bs) return { ok: false, error: 'baseUrl invalide' };
    let epFile = null;
    if (Array.isArray(endpoints) && endpoints.length) {
      epFile = path.join(UPLOAD, 'idor_' + now() + '.txt');
      fs.writeFileSync(epFile, endpoints.map(e => String(e).slice(0, 500)).join('\n'));
    }
    const id = 'idor_' + now().toString(36);
    const t = task(id, 'idor');
    setImmediate(async () => {
      try {
        const IDORScanner = require('./idor-scanner');
        const sc = new IDORScanner(path.join(OUTPUT, 'idor'));
        const hdrs = {};
        if (headers && typeof headers === 'object') for (const k of Object.keys(headers)) hdrs[k] = String(headers[k]);
        if (cookie) hdrs['Cookie'] = String(cookie).slice(0, 2000);
        const res = epFile
          ? await sc.scanEndpoints(epFile, hdrs)
          : await sc.apiIDORScan(bs, (hdrs['Authorization'] || '').replace(/^Bearer\s+/i, ''));
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'idor', count: Array.isArray(res) ? res.length : 0 });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id };
  });

  // ── GraphQL ─────────────────────────────────────────────────────────────
  fastify.post('/api/weblab/graphql/scan', async (req) => {
    const { url, attack } = req.body || {};
    const u = sanitizeUrl(url);
    if (!u) return { ok: false, error: 'URL cible invalide' };
    try {
      const GraphQLScanner = require('./graphql-scanner');
      const scanner = new GraphQLScanner();
      let res;
      if (attack === 'introspection') res = await scanner.introspectionQuery(u);
      else if (attack === 'batching') res = await scanner.batchingAttack(u);
      else if (attack === 'aliasbomb') res = await scanner.aliasBombAttack(u);
      else if (attack === 'sqli') { const schema = await scanner.introspectionQuery(u).catch(() => null); res = await scanner.sqlInjectionProbe(u, schema || {}); }
      else res = await scanner.runFullScan(u);
      return { ok: true, attack: attack || 'full', url: u, ...res };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── Fuzzing ─────────────────────────────────────────────────────────────
  fastify.post('/api/weblab/fuzz/run', async (req) => {
    const { target, techStack, endpoints } = req.body || {};
    const u = sanitizeUrl(target);
    if (!u) return { ok: false, error: 'URL cible invalide' };
    const id = 'fuzz_' + now().toString(36);
    const t = task(id, 'fuzz');
    setImmediate(async () => {
      try {
        const FuzzingEngine = require('./fuzzing-engine');
        const fz = new FuzzingEngine({ outputDir: path.join(OUTPUT, 'fuzzing') });
        const res = await fz.run(u, { techStack: techStack || [], endpoints: endpoints || [], log: (m) => logTask(id, '[fuzz] ' + m, 'weblab-log') });
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'fuzz', findings: (res.findings || []).length });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id };
  });

  fastify.get('/api/weblab/fuzz/status', async () => {
    try {
      const FuzzingEngine = require('./fuzzing-engine');
      const fz = new FuzzingEngine({ outputDir: path.join(OUTPUT, 'fuzzing') });
      return { ok: true, status: fz.getStatus() };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── JWT / Cookies ───────────────────────────────────────────────────────
  fastify.post('/api/weblab/jwt/decode', async (req) => {
    const { token } = req.body || {};
    if (!token) return { ok: false, error: 'JWT requis' };
    try {
      const JWTToolkit = require('./jwt-toolkit');
      const j = new JWTToolkit();
      return { ok: true, decoded: j.decode(String(token).slice(0, 20000)) };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/weblab/jwt/analyze', async (req) => {
    const { token } = req.body || {};
    if (!token) return { ok: false, error: 'JWT requis' };
    try {
      const JWTToolkit = require('./jwt-toolkit');
      const j = new JWTToolkit();
      return { ok: true, analysis: j.analyze(String(token).slice(0, 20000)) };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/weblab/jwt/forge', async (req) => {
    const { token, variant, kidPayload } = req.body || {};
    if (!token) return { ok: false, error: 'JWT requis' };
    try {
      const JWTToolkit = require('./jwt-toolkit');
      const j = new JWTToolkit();
      let forged;
      if (variant === 'none') forged = j.forgeNone(token);
      else if (variant === 'kid') forged = j.forgeKidInjection(token, kidPayload || '');
      else if (variant === 'admin') forged = j.forgeAdminClaim(token);
      else forged = { error: 'variant inconnu (none|kid|admin)' };
      return { ok: true, variant: variant || 'all', forged };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/weblab/jwt/probe', async (req) => {
    const { token, targetUrl, endpoint } = req.body || {};
    if (!token) return { ok: false, error: 'JWT requis' };
    const u = sanitizeUrl(targetUrl);
    if (!u) return { ok: false, error: 'targetUrl requis' };
    try {
      const JWTToolkit = require('./jwt-toolkit');
      const j = new JWTToolkit();
      const res = await j.replayTest(token, u, endpoint || '/');
      return { ok: true, tested: res };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // Cookie decrypt / decode generic
  fastify.post('/api/weblab/cookie/decode', async (req) => {
    const { cookieHeader } = req.body || {};
    if (!cookieHeader) return { ok: false, error: 'Cookie header requis' };
    const parts = (String(cookieHeader).slice(0, 10000)).split(';');
    const decoded = parts.map(p => {
      const idx = p.indexOf('=');
      const name = idx > -1 ? p.slice(0, idx).trim() : p.trim();
      const value = idx > -1 ? p.slice(idx + 1).trim() : '';
      const out = { name, value, len: value.length };
      if (/^[A-Za-z0-9+/=_-]+$/.test(value) && value.length % 4 === 0) {
        try { out.base64 = Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'); } catch {}
      }
      try { out.urlDecoded = decodeURIComponent(value); } catch {}
      if (value.split('.').length === 3) out.looksLikeJwt = true;
      return out;
    });
    return { ok: true, cookies: decoded };
  });

  // ── Config Hunter ───────────────────────────────────────────────────────
  fastify.post('/api/weblab/config/hunt', async (req) => {
    const { domains } = req.body || {};
    if (!Array.isArray(domains) || !domains.length) return { ok: false, error: 'Liste de domaines requise' };
    const clean = domains.map(d => sanitizeTarget(d)).filter(Boolean).slice(0, 200);
    if (!clean.length) return { ok: false, error: 'Aucun domaine valide' };
    const id = 'config_' + now().toString(36);
    const t = task(id, 'config');
    const file = path.join(UPLOAD, 'config_' + id + '.txt');
    fs.writeFileSync(file, clean.join('\n'));
    setImmediate(async () => {
      try {
        const ConfigHunter = require('./config-hunter');
        const ch = new ConfigHunter({ outputDir: path.join(OUTPUT, 'config') });
        const res = await ch.hunt(file);
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'config', found: res && res.found ? res.found.length : 0 });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id, domains: clean.length };
  });

  // ── Data / Secrets Extractor ────────────────────────────────────────────
  fastify.post('/api/weblab/extract/scan', async (req) => {
    const { path: scanPath, target, deep } = req.body || {};
    if (!scanPath || !fs.existsSync(String(scanPath))) return { ok: false, error: 'Chemin invalide' };
    const safePath = String(scanPath).slice(0, 2048);
    const tgt = target ? sanitizeTarget(target) : null;
    try {
      const DataExtractor = require('./data-extractor');
      const dx = new DataExtractor({ outputDir: path.join(OUTPUT, 'extracted') });
      const res = await dx.run(safePath, { target: tgt || 'local', deep: deep !== false });
      return { ok: true, ...res, source: safePath };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/weblab/extract/pro', async (req) => {
    const { dir, targetDir, deep } = req.body || {};
    const d = String(dir || targetDir || '');
    if (!d || !fs.existsSync(d)) return { ok: false, error: 'Répertoire valide requis' };
    try {
      const DataExtractorPro = require('./data-extractor-pro');
      const dxp = new DataExtractorPro({ outputDir: path.join(OUTPUT, 'extracted-pro') });
      const res = await dxp.extractAndExploit(d, { deep: deep !== false });
      return { ok: true, ...res, source: d };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/weblab/extract/creds', async (req) => {
    const { text, file } = req.body || {};
    try {
      const CredentialHarvester = require('./credential-harvester');
      const ch = new CredentialHarvester(path.join(OUTPUT, 'creds'));
      if (file) { if (!fs.existsSync(file)) return { ok: false, error: 'Fichier introuvable' }; return { ok: true, ...ch.scanFile(file) }; }
      if (!text) return { ok: false, error: 'text ou file requis' };
      return { ok: true, ...ch.scanText(text, 'api') };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── Payload Factory ─────────────────────────────────────────────────────
  fastify.post('/api/weblab/payload/generate', async (req) => {
    const { type, callbackURL, lhost, lport, options, template } = req.body || {};
    try {
      const PayloadFactory = require('./payload-factory');
      const pf = new PayloadFactory(path.join(OUTPUT, 'payloads'));
      let payload = null;
      if (type === 'browser') payload = pf.generateBrowserPayload(callbackURL, options || {});
      else if (type === 'powershell') payload = pf.generatePowerShellPayload(lhost, lport, options || {});
      else if (type === 'python') payload = pf.generatePythonPayload(lhost, lport, options || {});
      else if (type === 'macro') payload = pf.generateMacroPayload(callbackURL);
      else if (type === 'phishing') payload = pf.generatePhishingLink(template, callbackURL, options || {});
      else return { ok: false, error: 'type inconnu (browser|powershell|python|macro|phishing)' };
      return { ok: true, type, ...payload };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.get('/api/weblab/payload/types', async () => ({
    ok: true, types: ['browser', 'powershell', 'python', 'macro', 'phishing']
  }));

  // ── Burp passive crawl ──────────────────────────────────────────────────
  fastify.post('/api/weblab/burp/passive', async (req) => {
    const { url } = req.body || {};
    const u = sanitizeUrl(url);
    if (!u) return { ok: false, error: 'URL cible invalide' };
    const id = 'burp_' + now().toString(36);
    const t = task(id, 'burp');
    setImmediate(async () => {
      try {
        const BurpSuiteCLI = require('./burp-suite');
        const burp = new BurpSuiteCLI(path.join(OUTPUT, 'burp'));
        const res = await burp.passiveCrawl(u);
        taskDone(id, res);
        broadcast({ type: 'weblab-done', taskId: id, kind: 'burp', ok: res.ok });
      } catch (e) { taskFail(id, e); broadcast({ type: 'weblab-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id };
  });

  // ── Exploit Guide ───────────────────────────────────────────────────────
  fastify.post('/api/weblab/guide/exploit', async (req) => {
    const { finding, ctx } = req.body || {};
    if (!finding || !finding.title) return { ok: false, error: 'Finding (title) requis' };
    try {
      const ExploitGuide = require('./exploit-guide');
      const eg = new ExploitGuide();
      const res = await eg.exploit(finding, ctx || {});
      return { ok: true, guide: res };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // Disponibilité des outils du Web Lab
  fastify.get('/api/weblab/tools', async () => {
    const tools = {};
    const candidates = {
      xsstrike: ['weapons/XSStrike/xsstrike.py', '/usr/share/XSStrike/xsstrike.py'],
      sqlmap: ['/usr/bin/sqlmap', '/usr/local/bin/sqlmap'],
      ghauri: ['weapons/ghauri/ghauri.py', '/usr/local/bin/ghauri'],
      dalfox: ['/usr/local/bin/dalfox', '/home/mass/go/bin/dalfox'],
      hydra: ['/usr/bin/hydra', '/usr/sbin/hydra'],
      john: ['/usr/sbin/john', '/usr/bin/john'],
      commix: ['weapons/commix/commix.py'],
      xorsearch: ['/usr/bin/xortool', '/usr/local/bin/xortool'],
      hashid: ['/usr/bin/hashid', '/usr/local/bin/hashid'],
      dig: ['/usr/bin/dig'],
      nmap: ['/usr/bin/nmap'],
      tshark: ['/usr/bin/tshark'],
    };
    const root = path.resolve(__dirname, '..');
    for (const [name, paths] of Object.entries(candidates)) {
      let found = null;
      for (const p of paths) { if (fs.existsSync(p.startsWith('/') ? p : path.join(root, p))) { found = p; break; } }
      tools[name] = { installed: !!found, path: found };
    }
    return { ok: true, tools };
  });

  // ────────────────────────────────────────────────────────────────────────
  //  CRYPTO & CIPHERS   (/api/cryptolab/*)
  // ────────────────────────────────────────────────────────────────────────

  // AES-256-GCM par clé / phrase de passe (module encrypted-messages)
  fastify.post('/api/cryptolab/aes/encrypt', async (req) => {
    const { plain, passphrase, iterations } = req.body || {};
    const EncryptedMessages = require('./encrypted-messages');
    const em = new EncryptedMessages({ iterations: Math.min(parseInt(iterations) || 100000, 1000000) });
    return em.encryptAES(String(plain || ''), String(passphrase || ''));
  });

  fastify.post('/api/cryptolab/aes/decrypt', async (req) => {
    const { blob, passphrase } = req.body || {};
    const EncryptedMessages = require('./encrypted-messages');
    const em = new EncryptedMessages();
    return em.decryptAES(String(blob || ''), String(passphrase || ''));
  });

  // Chiffres classiques (CTF / crypto lab)
  fastify.post('/api/cryptolab/cipher', async (req) => {
    const { mode, text, key, shift } = req.body || {};
    if (!text) return { ok: false, error: 'text requis' };
    try {
      const EncryptedMessages = require('./encrypted-messages');
      const em = new EncryptedMessages();
      const t = String(text).slice(0, 20000);
      let result;
      switch (String(mode || 'caesar')) {
        case 'caesar': result = em.caesar(t, parseInt(shift) || (key ? key.length % 26 : 3)); break;
        case 'rot13': result = em.caesar(t, 13); break;
        case 'atbash': result = em.atbash(t); break;
        case 'vigenere': result = em.vigenere(t, String(key || ''), 'encrypt'); break;
        case 'vigenere-decrypt': result = em.vigenere(t, String(key || ''), 'decrypt'); break;
        case 'xor': result = em.xor(t, String(key || 'secret')); break;
        case 'reverse': result = em.reverse(t); break;
        case 'base64-encode': result = { result: Buffer.from(t, 'utf8').toString('base64'), mode: 'base64', action: 'encode' }; break;
        case 'base64-decode': result = { result: Buffer.from(t, 'base64').toString('utf8'), mode: 'base64', action: 'decode' }; break;
        case 'hex-encode': result = { result: Buffer.from(t, 'utf8').toString('hex'), mode: 'hex', action: 'encode' }; break;
        case 'hex-decode': result = { result: Buffer.from(t, 'hex').toString('utf8'), mode: 'hex', action: 'decode' }; break;
        default: return { ok: false, error: 'mode inconnu' };
      }
      return { ok: true, mode, text: t.length > 400 ? t.slice(0, 400) + '…' : t, result };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // brute-force de chiffres simples (petits blobs)
  fastify.post('/api/cryptolab/cipher/crack', async (req) => {
    const { blob } = req.body || {};
    if (!blob) return { ok: false, error: 'blob requis' };
    try {
      const EncryptedMessages = require('./encrypted-messages');
      const em = new EncryptedMessages();
      const res = em.crackSimple(String(blob).slice(0, 20000));
      return { ok: true, ...res };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // Hash studio (password-toolbox + hash-vérif via hash-cracker-pro)
  fastify.post('/api/cryptolab/hash/generate', async (req) => {
    const { text, algos } = req.body || {};
    if (!text) return { ok: false, error: 'text requis' };
    try {
      const PasswordToolbox = require('./password-toolbox');
      const pt = new PasswordToolbox();
      const list = Array.isArray(algos) && algos.length ? algos : ['md5', 'sha1', 'sha256', 'sha512', 'ntlm'];
      const results = {};
      for (const a of list) {
        try { results[a] = pt.hash(String(text), a).hash || pt.hash(String(text), a).value; } catch {}
      }
      return { ok: true, input: String(text), results };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/cryptolab/hash/identify', async (req) => {
    const { hash } = req.body || {};
    if (!hash) return { ok: false, error: 'hash requis' };
    try {
      const PasswordToolbox = require('./password-toolbox');
      const pt = new PasswordToolbox();
      const id = pt.identify(String(hash).trim().slice(0, 512));
      return { ok: true, hash: String(hash).slice(0, 80), identification: id };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.post('/api/cryptolab/password/analyze', async (req) => {
    const { password } = req.body || {};
    if (password === undefined) return { ok: false, error: 'password requis' };
    try {
      const PasswordToolbox = require('./password-toolbox');
      const pt = new PasswordToolbox();
      const ana = pt.analyze(String(password));
      return { ok: true, ...(ana || {}) };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // JWT decode (raccourci depuis weblab) — utile au lab cookie
  fastify.post('/api/cryptolab/jwt/decode', async (req) => {
    const { token } = req.body || {};
    if (!token) return { ok: false, error: 'JWT requis' };
    try {
      const JWTToolkit = require('./jwt-toolkit');
      const j = new JWTToolkit();
      return { ok: true, token: String(token).slice(0, 400), decoded: j.decode(String(token)) };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ────────────────────────────────────────────────────────────────────────
  //  DNS GRABBER   (/api/dnstool/*)
  // ────────────────────────────────────────────────────────────────────────

  fastify.post('/api/dnstool/recon', async (req) => {
    const { domain } = req.body || {};
    const d = sanitizeTarget(domain);
    if (!d) return { ok: false, error: 'Domaine invalide' };
    const id = 'dns_' + now().toString(36);
    const t = task(id, 'dns');
    setImmediate(async () => {
      try {
        const DNSGrabber = require('./dns-grabber');
        const dg = new DNSGrabber(path.join(OUTPUT, 'dns'));
        dg._log = (m) => logTask(id, '[dns] ' + m, 'dnstool-log');
        const res = await dg.fullRecon(d);
        taskDone(id, res);
        broadcast({ type: 'dnstool-done', taskId: id, domain: d, records: Object.keys(res.records || {}).length });
      } catch (e) { taskFail(id, e); broadcast({ type: 'dnstool-error', taskId: id, error: e.message }); }
    });
    return { ok: true, id, domain: d };
  });

  fastify.post('/api/dnstool/mass', async (req) => {
    const { domains } = req.body || {};
    if (!Array.isArray(domains) || !domains.length) return { ok: false, error: 'Liste de domaines requise' };
    const clean = domains.map(sanitizeTarget).filter(Boolean).slice(0, 500);
    const file = path.join(UPLOAD, 'dns_mass_' + now() + '.txt');
    fs.writeFileSync(file, clean.join('\n'));
    try {
      const DNSGrabber = require('./dns-grabber');
      const dg = new DNSGrabber(path.join(OUTPUT, 'dns'));
      const res = await dg.massDNS(file, path.join(OUTPUT, 'dns', 'mass_' + now() + '.txt'));
      return { ok: true, ...res };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.get('/api/dnstool/state', async () => {
    const dnsTasks = Array.from(tasks.values()).filter(t => t.kind === 'dns').map(t => ({ id: t.id, domain: t.domain, status: t.status, logs: t.logs.slice(-20) }));
    return { ok: true, tasks: dnsTasks.slice(-10) };
  });

  // ────────────────────────────────────────────────────────────────────────
  //  BRUTEFORCE SERVICES   (/api/bruteforce/*)
  // ────────────────────────────────────────────────────────────────────────

  fastify.post('/api/bruteforce/run', async (req) => {
    const { service, target, port, path: loginPath } = req.body || {};
    const tgt = sanitizeTarget(target);
    if (!tgt) return { ok: false, error: 'Cible invalide' };
    if (!['ssh', 'ftp', 'http-post'].includes(service)) return { ok: false, error: 'service inconnu (ssh|ftp|http-post)' };
    // logger minimal compatible (console)
    const logger = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} };
    try {
      const BruteforceModule = require('./bruteforce');
      const bf = new BruteforceModule(logger);
      let res;
      if (service === 'ssh') res = await bf.ssh(tgt, parseInt(port) || 22);
      else if (service === 'ftp') res = await bf.ftp(tgt, parseInt(port) || 21);
      else res = await bf.httpPost(tgt, String(loginPath || '/login').slice(0, 200));
      return { ok: true, service, target: tgt, ...res };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  fastify.get('/api/bruteforce/wordlists', async () => {
    const list = [];
    const seclistsDirs = ['/usr/share/seclists', '/usr/share/wordlists', path.join(__dirname, '..', 'wordlists')];
    for (const d of seclistsDirs) {
      if (!fs.existsSync(d)) continue;
      const walk = (dir, depth) => {
        if (depth > 2) return;
        let entries = [];
        try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
          const p = path.join(dir, e.name);
          if (e.isDirectory()) walk(p, depth + 1);
          else if (/\.(txt|lst|lst)$/i.test(e.name)) list.push({ path: p, size: fs.statSync(p).size, entries: 0 });
        }
      };
      walk(d, 0);
    }
    return { ok: true, wordlists: list.slice(0, 200) };
  });

  return { tasks, logTask };
}

module.exports = initBridge;