'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// OMNI Live Probe — recon réelle sans dépendance externe
// ═══════════════════════════════════════════════════════════════════════════
// Fingerprint HTTP + port scan léger + chemins sensibles + détection techno,
// tout en Node pur. Fournit un contexte REEL aux agents seniors pour qu'ils
// analysent une cible vivante plutôt qu'un objet théorique.
// ═══════════════════════════════════════════════════════════════════════════

const http = require('http');
const https = require('https');
const net = require('net');
const dns = require('dns').promises;
const { URL } = require('url');
const knowledge = require('./pentest-knowledge');

const UA = 'Mozilla/5.0 (OMNI-Kraken LiveProbe)';

// ─── HTTP fetch simple avec timeout ──────────────────────────────────────
function fetch(urlStr, { timeout = 5000, method = 'GET', headers = {} } = {}) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(urlStr); } catch (e) { return resolve({ error: 'bad-url' }); }
    const client = u.protocol === 'https:' ? https : http;
    const req = client.request({
      hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search, method,
      headers: Object.assign({ 'User-Agent': UA, 'Accept': '*/*' }, headers),
      rejectUnauthorized: false
    }, (res) => {
      let body = '', len = 0;
      res.on('data', c => { len += c.length; if (body.length < 32 * 1024) body += c.toString('utf8'); });
      res.on('end', () => resolve({
        status: res.statusCode, headers: res.headers, body, bodyLength: len,
        finalUrl: urlStr, redirect: res.headers.location || null
      }));
    });
    req.on('error', (e) => resolve({ error: e.message }));
    req.setTimeout(timeout, () => { req.destroy(); resolve({ error: 'timeout' }); });
    req.end();
  });
}

// ─── Port scan léger (TCP connect, pas SYN) ──────────────────────────────
function scanPort(host, port, timeout = 1500) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let banner = '';
    sock.setTimeout(timeout);
    sock.on('connect', () => {
      // Banner grab : attend qq ms sur stdout
      setTimeout(() => { sock.destroy(); resolve({ port, open: true, banner: banner.slice(0, 200) }); }, 400);
    });
    sock.on('data', (c) => { banner += c.toString('utf8'); });
    sock.on('timeout', () => { sock.destroy(); resolve({ port, open: false }); });
    sock.on('error', () => resolve({ port, open: false }));
    sock.connect(port, host);
  });
}

const TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
                   993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432, 5900, 5985,
                   6379, 8000, 8080, 8443, 9000, 9090, 9200, 11211, 27017];

async function portScan(host, ports) {
  const list = ports || TOP_PORTS;
  const results = await Promise.all(list.map(p => scanPort(host, p)));
  return results.filter(r => r.open);
}

// ─── Détection technologies (signatures Wappalyzer-like minimales) ───────
const TECH_SIGS = [
  { tech: 'nginx',        header: 'server', re: /nginx\/?([\d.]+)?/i },
  { tech: 'apache',       header: 'server', re: /apache(?:\/(\d[\d.]*))?/i },
  { tech: 'iis',          header: 'server', re: /iis\/?([\d.]+)?/i },
  { tech: 'cloudflare',   header: 'server', re: /cloudflare/i },
  { tech: 'cloudfront',   header: 'via',    re: /cloudfront/i },
  { tech: 'akamai',       header: 'server', re: /akamai/i },
  { tech: 'imperva',      header: 'x-iinfo', re: /./ },
  { tech: 'aws-elb',      header: 'server', re: /awselb/i },
  { tech: 'express',      header: 'x-powered-by', re: /express/i },
  { tech: 'php',          header: 'x-powered-by', re: /php\/?([\d.]+)?/i },
  { tech: 'asp.net',      header: 'x-powered-by', re: /asp\.net/i },
  { tech: 'phpmyadmin',   body: /phpMyAdmin/i },
  { tech: 'wordpress',    body: /wp-(content|includes|json)/i },
  { tech: 'drupal',       body: /Drupal\.settings|drupal-/i },
  { tech: 'joomla',       body: /joomla|administrator\/index\.php/i },
  { tech: 'react',        body: /__REACT_DEVTOOLS_GLOBAL_HOOK__|data-reactroot/i },
  { tech: 'vue',          body: /__VUE__|v-(if|for|bind|on)/i },
  { tech: 'angular',      body: /ng-app|ng-controller|angular/i },
  { tech: 'jquery',       body: /jquery[-.](\d[\d.]*)?/i },
  { tech: 'bootstrap',    body: /bootstrap[-.](\d[\d.]*)?/i },
  { tech: 'laravel',      cookie: /laravel_session/i },
  { tech: 'django',       cookie: /csrftoken|sessionid/i },
  { tech: 'rails',        cookie: /_rails|_session_id/i },
  { tech: 'spring',       cookie: /JSESSIONID/i, body: /spring-boot|org\.springframework/i },
  { tech: 'jsp-tomcat',   header: 'server', re: /tomcat/i },
  { tech: 'jenkins',      header: 'x-jenkins', re: /./ },
  { tech: 'gitlab',       body: /GitLab|gitlab-/i },
  { tech: 'grafana',      body: /grafana/i, header: 'x-gnu-trace-id', re: /./ },
  { tech: 'prometheus',   body: /prometheus|# HELP/i },
  { tech: 'kibana',       body: /kbn-name/i }
];

const WAF_SIGS = [
  { waf: 'cloudflare',  server: /cloudflare/i, cookie: /__cfduid|cf_clearance/i },
  { waf: 'aws',         header: 'x-amz-cf-id', re: /./ },
  { waf: 'akamai',      header: 'x-akamai-staging', re: /./ },
  { waf: 'imperva',     header: 'x-iinfo', re: /./ },
  { waf: 'sucuri',      header: 'x-sucuri-id', re: /./ },
  { waf: 'f5',          cookie: /TS[0-9a-f]{8,}/i },
  // ModSecurity : détection via header (X-Mod-Security-...) ou response de blocage,
  // PAS via mention texte dans le body (évite faux positif sur pages qui parlent de WAF)
  { waf: 'modsecurity', header: 'x-mod-security-message', re: /./ }
];

function detectTech(res) {
  if (!res || !res.headers) return { technologies: [], waf: null };
  const hdr = Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k.toLowerCase(), String(Array.isArray(v) ? v[0] : v)]));
  const body = String(res.body || '');
  const cookies = (hdr['set-cookie'] || '').toString();

  const technologies = [];
  for (const sig of TECH_SIGS) {
    let hit = false, version = null;
    if (sig.header && hdr[sig.header]) {
      const m = String(hdr[sig.header]).match(sig.re || /./);
      if (m) { hit = true; version = m[1] || null; }
    }
    if (!hit && sig.body && sig.body.test(body)) { hit = true; const m = body.match(sig.body); version = (m && m[1]) || null; }
    if (!hit && sig.cookie && sig.cookie.test(cookies)) hit = true;
    if (hit) technologies.push(version ? `${sig.tech} ${version}` : sig.tech);
  }

  let waf = null;
  for (const sig of WAF_SIGS) {
    if (sig.server && sig.server.test(hdr.server || '')) { waf = sig.waf; break; }
    if (sig.header && hdr[sig.header]) { waf = sig.waf; break; }
    if (sig.cookie && sig.cookie.test(cookies)) { waf = sig.waf; break; }
    if (sig.body && sig.body.test(body)) { waf = sig.waf; break; }
  }
  return { technologies: [...new Set(technologies)], waf };
}

// ─── Discovery chemins sensibles (concurrent limité, deadline globale) ──
async function discoverPaths(baseUrl, paths, { concurrency = 16, timeout = 2500, deadline = 8000 } = {}) {
  const u = new URL(baseUrl);
  const root = `${u.protocol}//${u.host}`;
  const found = [];
  const queue = paths.slice();
  const startAt = Date.now();
  const workers = Array.from({ length: concurrency }, async () => {
    while (queue.length) {
      if (Date.now() - startAt > deadline) return; // deadline atteint
      const p = queue.shift();
      if (!p) break;
      const res = await fetch(root + p, { timeout });
      if (res.status && res.status < 400) found.push({ path: p, status: res.status, length: res.bodyLength });
      else if (res.status === 401 || res.status === 403) found.push({ path: p, status: res.status, note: 'protected' });
    }
  });
  await Promise.all(workers);
  return found.sort((a, b) => a.status - b.status);
}

// ─── Full probe : tout en un ─────────────────────────────────────────────
// paths='quick' (30 chemins critiques) | 'all' (157) | 'secrets' | 'admin' | 'none' | [...]
// ports='top' (37) | 'quick' (12 critiques) | 'none' | [...]
async function fullProbe(target, { paths = 'quick', ports = 'quick', timeout = 4000, totalBudget = 15000 } = {}) {
  const t0 = Date.now();
  let url;
  try { url = new URL(target.startsWith('http') ? target : 'http://' + target); }
  catch (e) { return { error: 'bad-target' }; }
  const host = url.hostname;

  const QUICK_PORTS = [21, 22, 80, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017];
  const portsToScan = ports === 'top' ? TOP_PORTS
    : ports === 'quick' ? QUICK_PORTS
    : ports === 'none' ? []
    : Array.isArray(ports) ? ports : QUICK_PORTS;

  // Parallèle : DNS + HTTP + scan ports (deadline totale)
  const deadlinePromise = new Promise(r => setTimeout(() => r({ deadline: true }), totalBudget));
  const tasks = {
    dns: dns.resolve4(host).catch(() => []),
    http: fetch(url.toString(), { timeout }),
    httpOptions: fetch(url.toString(), { method: 'OPTIONS', timeout: Math.min(timeout, 3000) }),
    ports: portsToScan.length ? portScan(host, portsToScan) : Promise.resolve([])
  };
  const [dnsR, httpR, httpOpts, portsR] = await Promise.all([
    Promise.race([tasks.dns, deadlinePromise]).then(v => v && v.deadline ? [] : v),
    Promise.race([tasks.http, deadlinePromise]).then(v => v && v.deadline ? { error: 'deadline' } : v),
    Promise.race([tasks.httpOptions, deadlinePromise]).then(v => v && v.deadline ? { error: 'deadline' } : v),
    Promise.race([tasks.ports, deadlinePromise]).then(v => v && v.deadline ? [] : v)
  ]);

  // Tech & WAF
  const tech = detectTech(httpR);

  // Params
  const params = Array.from(url.searchParams.keys());

  // Headers de sécurité
  const h = (httpR.headers && Object.fromEntries(Object.entries(httpR.headers).map(([k,v]) => [k.toLowerCase(), v]))) || {};
  const security_headers = {
    'strict-transport-security': !!h['strict-transport-security'],
    'content-security-policy':   !!h['content-security-policy'],
    'x-frame-options':           !!h['x-frame-options'],
    'x-content-type-options':    !!h['x-content-type-options'],
    'referrer-policy':           !!h['referrer-policy'],
    'permissions-policy':        !!h['permissions-policy']
  };
  const missing_security_headers = Object.entries(security_headers).filter(([, v]) => !v).map(([k]) => k);

  // Paths scan — mode "quick" = top 30 critiques, deadline 5s
  let pathsList = [];
  const QUICK_PATHS = [
    '/.env','/.git/config','/wp-config.php','/config.php','/.aws/credentials',
    '/backup.zip','/backup.sql','/db.sql','/.htaccess','/.DS_Store',
    '/admin','/admin/login','/wp-admin','/phpmyadmin','/manager/html',
    '/server-status','/server-info','/.well-known/security.txt',
    '/robots.txt','/sitemap.xml','/debug/vars','/actuator/env',
    '/actuator/heapdump','/api','/api/v1','/api/users','/swagger-ui.html',
    '/graphql','/health','/metrics'
  ];
  if (paths === 'quick') pathsList = QUICK_PATHS;
  else if (paths === 'all') pathsList = knowledge.allPaths();
  else if (paths === 'secrets') pathsList = knowledge.pathsFor('secrets');
  else if (paths === 'admin') pathsList = knowledge.pathsFor('admin');
  else if (paths === 'none') pathsList = [];
  else if (Array.isArray(paths)) pathsList = paths;
  const remaining = totalBudget - (Date.now() - t0);
  const foundPaths = (pathsList.length && remaining > 1500) ? await discoverPaths(url.toString(), pathsList, { timeout: 2500, deadline: Math.min(remaining - 500, 8000) }) : [];

  // Services depuis ports
  const portServiceMap = { 21:'ftp', 22:'ssh', 23:'telnet', 25:'smtp', 53:'dns', 80:'http', 110:'pop3',
    111:'rpcbind', 135:'msrpc', 139:'netbios', 143:'imap', 443:'https', 445:'smb', 1433:'mssql',
    1521:'oracle', 2049:'nfs', 2375:'docker', 3000:'nodejs', 3306:'mysql', 3389:'rdp',
    5432:'postgres', 5900:'vnc', 5985:'winrm', 6379:'redis', 8000:'http-alt', 8080:'http-proxy',
    8443:'https-alt', 9000:'php-fpm', 9090:'prometheus', 9200:'elasticsearch', 11211:'memcached', 27017:'mongodb' };
  const services = portsR.map(p => ({ port: p.port, service: portServiceMap[p.port] || 'unknown', banner: p.banner }));

  // Server header → version
  const serverBanner = h.server || null;

  return {
    target, hostname: host, url: url.toString(),
    elapsedMs: Date.now() - t0,
    dns: { ips: dnsR },
    http: {
      status: httpR.status, redirect: httpR.redirect,
      server: serverBanner, title: (String(httpR.body||'').match(/<title[^>]*>([^<]+)/i) || [])[1] || null,
      bodyLength: httpR.bodyLength
    },
    http_options: { status: httpOpts && httpOpts.status, allow: httpOpts && httpOpts.headers && httpOpts.headers.allow },
    technologies: tech.technologies,
    waf: tech.waf,
    framework: tech.technologies.find(t => /react|vue|angular|laravel|django|rails|spring/i.test(t)) || null,
    params,
    security_headers, missing_security_headers,
    ports: portsR,
    services,
    found_paths: foundPaths,
    risks: computeRisks({ missing_security_headers, services, foundPaths, httpR, params, tech })
  };
}

// ─── Scoring de risques basé sur la probe ───────────────────────────────
function computeRisks({ missing_security_headers, services, foundPaths, httpR, params, tech }) {
  const risks = [];
  if (missing_security_headers.includes('content-security-policy')) risks.push({ severity: 'medium', title: 'CSP absent — XSS impact amplifié' });
  if (missing_security_headers.includes('strict-transport-security')) risks.push({ severity: 'medium', title: 'HSTS absent — downgrade HTTPS possible' });
  if (missing_security_headers.includes('x-frame-options')) risks.push({ severity: 'low', title: 'X-Frame-Options absent — clickjacking' });
  const findSvc = (name) => services.find(s => s.service === name);
  if (findSvc('redis')) risks.push({ severity: 'critical', title: 'Redis exposé — probable no-auth → RCE via CONFIG SET' });
  if (findSvc('mongodb')) risks.push({ severity: 'critical', title: 'MongoDB exposé — probable no-auth → dump total' });
  if (findSvc('docker')) risks.push({ severity: 'critical', title: 'Docker API exposée — RCE direct via /containers/create' });
  if (findSvc('elasticsearch')) risks.push({ severity: 'high', title: 'Elasticsearch exposé — index dump possible' });
  if (findSvc('memcached')) risks.push({ severity: 'medium', title: 'Memcached exposé — amplification DDoS' });
  if (findSvc('smb')) risks.push({ severity: 'high', title: 'SMB exposé — tester null session + EternalBlue' });
  if (findSvc('rdp')) risks.push({ severity: 'high', title: 'RDP exposé — brute force + BlueKeep si Windows 7/2008' });
  if (findSvc('ftp')) risks.push({ severity: 'medium', title: 'FTP exposé — tester anonymous login' });
  if (findSvc('telnet')) risks.push({ severity: 'high', title: 'Telnet exposé — protocole clair, legacy' });
  foundPaths.forEach(fp => {
    if (/\.env|\.git|wp-config|credentials|\.aws/.test(fp.path)) risks.push({ severity: 'critical', title: 'Fichier sensible exposé : ' + fp.path });
    else if (/admin|phpmyadmin|actuator|debug/.test(fp.path)) risks.push({ severity: 'high', title: 'Panel/debug accessible : ' + fp.path });
    else if (/backup|dump|\.sql/.test(fp.path)) risks.push({ severity: 'critical', title: 'Backup exposé : ' + fp.path });
  });
  if (params.length && (!tech.waf || tech.waf === null)) risks.push({ severity: 'info', title: `${params.length} param(s) GET sans WAF détecté — fuzz ciblé recommandé` });
  // Détection versions obsolètes
  for (const t of tech.technologies) {
    if (/apache 2\.4\.49|apache 2\.4\.50/i.test(t)) risks.push({ severity: 'critical', title: 'Apache 2.4.49/50 → CVE-2021-41773/42013 path traversal + RCE' });
    if (/openssh.*8\.[0-5]/i.test(t)) risks.push({ severity: 'high', title: 'OpenSSH < 9.3 → CVE-2023-38408 / CVE-2024-6387' });
    if (/wordpress.*[0-4]\./i.test(t)) risks.push({ severity: 'medium', title: 'WordPress legacy — plugins vulnérables probables' });
    if (/log4j/i.test(t)) risks.push({ severity: 'critical', title: 'Log4j détecté — tester CVE-2021-44228 Log4Shell' });
  }
  return risks.sort((a, b) => {
    const w = { critical:4, high:3, medium:2, low:1, info:0 };
    return (w[b.severity]||0) - (w[a.severity]||0);
  });
}

// ─── Routes Fastify ─────────────────────────────────────────────────────
function registerRoutes(app) {
  app.post('/api/probe', async (req) => {
    const b = req.body || {};
    if (!b.target) return { error: 'target requis' };
    return fullProbe(b.target, { paths: b.paths || 'all', ports: b.ports || 'top', timeout: b.timeout || 5000 });
  });
  app.post('/api/probe/http', async (req) => fetch((req.body||{}).target, { timeout: 5000 }));
  app.post('/api/probe/ports', async (req) => ({ ports: await portScan((req.body||{}).host, (req.body||{}).ports) }));
  app.post('/api/probe/paths', async (req) => {
    const b = req.body || {};
    if (!b.baseUrl) return { error: 'baseUrl requis' };
    const paths = b.paths || knowledge.allPaths();
    return { found: await discoverPaths(b.baseUrl, paths, { concurrency: 10 }) };
  });
}

module.exports = {
  fetch, scanPort, portScan, fullProbe, discoverPaths, detectTech,
  computeRisks, TOP_PORTS, registerRoutes
};
