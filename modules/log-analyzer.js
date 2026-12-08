const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const url = require('url');

/**
 * Log Analyzer Pro — Détection & analyse de logs
 *
 * Deux volets :
 *  1. Détection de chemins de logs (disclosure web) : sonde une cible pour des paths
 *     connus (/var/log, /logs, error.log, access.log ...) renvoyant du contenu de log.
 *  2. Analyse de logs locaux : détection de format (Apache/Nginx/auth/syslog/Postgres),
 *     parsing (IPs, users, méthodes, URI, codes), stats & anomalies, scan de données
 *     sensibles (mots de passe, tokens, clés API, hashes, cartes, erreurs SQL...).
 */
class LogAnalyzer {
  constructor(opts = {}) {
    this.outputDir = opts.outputDir || path.join(__dirname, '..', 'output', 'logs');
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
    this.timeout = opts.timeout || 8000;
  }

  // ── 1. Détection de chemins de logs sur une cible web ────────────────────
  async detectLogPaths(target, opts = {}) {
    const base = target.replace(/\/+$/, '');
    const paths = opts.paths || [
      '/var/log/access.log', '/var/log/apache2/access.log', '/var/log/apache/access.log',
      '/var/log/nginx/access.log', '/var/log/nginx/error.log',
      '/logs/', '/log/', '/logs/access.log', '/logs/error.log',
      '/access.log', '/error.log', '/debug.log', '/app.log', '/application.log',
      '/wp-content/debug.log', '/storage/logs/laravel.log', '/tmp/access.log',
      '/../..//var/log/access.log', '/etc/passwd'
    ];
    const results = [];
    const max = opts.maxPaths || paths.length;
    for (const p of paths.slice(0, max)) {
      try {
        const r = await this._httpGet(base + p);
        if (r && r.status >= 200 && r.status < 300 && this._looksLikeLog(r.body)) {
          results.push({ path: p, status: r.status, size: (r.body || '').length, snippet: (r.body || '').slice(0, 200) });
        }
      } catch { /* ignore */ }
    }
    return { target: base, found: results, scanned: Math.min(paths.length, max) };
  }

  _looksLikeLog(body) {
    if (!body) return false;
    const score = (body.match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/g) || []).length
      + (body.match(/\[[^\]]+\]/g) || []).length
      + (body.match(/GET|POST|PUT|DELETE|CONNECT/g) || []).length
      + (body.match(/"\d{3}"/g) || []).length;
    return score >= 2;
  }

  _httpGet(_url) {
    return new Promise((resolve) => {
      const mod = /^https:/.test(_url) ? https : http;
      const req = mod.get(_url, { timeout: this.timeout, headers: { 'User-Agent': 'Mozilla/5.0' } }, (res) => {
        let body = '';
        res.on('data', (c) => { body += c; if (body.length > 20000) { body = body.slice(0, 20000); res.destroy(); } });
        res.on('end', () => resolve({ status: res.statusCode, body }));
      });
      req.on('error', () => resolve(null));
      req.on('timeout', () => { req.destroy(); resolve(null); });
    });
  }

  // ── 2. Analyse de logs locaux ────────────────────────────────────────────
  detectFormat(content) {
    if (!content || typeof content !== 'string') return 'unknown';
    // Apache/Nginx combined / common log
    if (/^\S+ - - \[\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2}/m.test(content)) return 'apache-combined';
    if (/^\S+ \S+ - \[\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2}/m.test(content)) return 'apache-vhost';
    // syslog
    if (/^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}/m.test(content)) return 'syslog';
    // sshd/auth
    if (/\b(sshd|pam_unix|sudo|su|login)\[/.test(content)) return 'auth';
    // PostgreSQL
    if (/\bERROR:\s+\d+p\d+/.test(content) || /\[[0-9a-f]+\] LOG:|DETAIL:|STATEMENT:/.test(content)) return 'postgresql';
    // JSON lines
    if (/^\s*\{.+\}\s*$/m.test(content)) return 'json-lines';
    return 'unknown';
  }

  parseLog(content) {
    const format = this.detectFormat(content);
    const entries = [];
    const ipRe = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
    const lines = content.split('\n').filter((l) => l.trim());

    for (const line of lines) {
      const ip = (line.match(ipRe) || [null])[0];
      let user = null, method = null, uri = null, status = null, ts = null;

      // Apache / Nginx
      const ap = line.match(/^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)[^"]*"\s+(\d{3})/);
      if (ap) {
        ts = ap[3]; user = ap[2] === '-' ? null : ap[2]; method = ap[4]; uri = ap[5]; status = parseInt(ap[6]);
      } else {
        // sshd/auth: "May  3 12:00:00 host sshd[123]: Failed password for root from 1.2.3.4"
        const auth = line.match(/(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})[^:]*:\s+.*?for\s+(\S+)\s+from\s+([\d.]+)/);
        if (auth) { ts = auth[1]; user = auth[2]; }
        const syslog = line.match(/^(\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})/);
        if (syslog && !ts) ts = syslog[1];
      }

      entries.push({ raw: line, ip, user, method, uri, status, ts });
    }
    return { format, count: entries.length, entries };
  }

  analyzeLog(content, source = 'inline') {
    const { format, entries } = this.parseLog(content);
    const top = (arr, n) => {
      const m = new Map();
      for (const e of arr) { if (e === null || e === undefined) continue; const k = String(e); m.set(k, (m.get(k) || 0) + 1); }
      return Array.from(m.entries()).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => ({ key: k, count: v }));
    };
    const ips = entries.map((e) => e.ip).filter(Boolean);
    const stats = {
      total: entries.length,
      uniqueIps: new Set(ips).size,
      topIps: top(entries.map((e) => e.ip), 10),
      topUris: top(entries.map((e) => e.uri), 10),
      topMethods: top(entries.map((e) => e.method), 5),
      errorCodes: entries.filter((e) => e.status && e.status >= 400).length,
      errors: entries.filter((e) => e.status && e.status >= 400).slice(0, 20)
    };
    // Anomalie : bursts de brute force (même IP avec beaucoup de 401/403)
    const anomalies = this._detectAnomalies(entries);
    const sensitive = this.scanSensitive(content);
    const report = { source, format, stats, anomalies, sensitive, findings: sensitive.findings };
    if (source !== 'inline') fs.writeFileSync(path.join(this.outputDir, `report_${Date.now()}.json`), JSON.stringify(report, null, 2));
    return report;
  }

  _detectAnomalies(entries) {
    const byIp = new Map();
    for (const e of entries) {
      if (!e.ip) continue;
      if (!byIp.has(e.ip)) byIp.set(e.ip, []);
      byIp.get(e.ip).push(e);
    }
    const anomalies = [];
    for (const [ip, list] of byIp) {
      const fails = list.filter((e) => e.status === 401 || e.status === 403).length;
      const total = list.length;
      if (fails >= 5 && fails / total > 0.5) {
        anomalies.push({ type: 'bruteforce', ip, severity: fails >= 20 ? 'critical' : 'high', attempts: fails, total });
      }
    }
    return anomalies;
  }

  // ── Scan de données sensibles ────────────────────────────────────────────
  scanSensitive(content) {
    const patterns = [
      { name: 'Mot de passe en clair', re: /\b(pass(?:word)?|pwd|passwd)\s*[=:]\s*["']?([^\s"'&,;]+)/gi, sev: 'critical' },
      { name: 'Jeton / Token', re: /\b(token|auth|bearer|session|api[_-]?key)\s*[=: ]\s*["']?([A-Za-z0-9._\-]{12,})/gi, sev: 'high' },
      { name: 'Clé API', re: /\b(api[_-]?key|secret|access[_-]?key|client[_-]?secret)\s*[=:]\s*["']?([A-Za-z0-9._\-]{16,})/gi, sev: 'high' },
      { name: 'Adresse e-mail', re: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, sev: 'low' },
      { name: 'Numéro de carte', re: /\b(?:\d[ -]*?){13,16}\b/g, sev: 'high' },
      { name: 'Hash de mot de passe', re: /\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$6\$[./A-Za-z0-9]{16}\$|\$1\$[./A-Za-z0-9]{8}\$|[a-f0-9]{32}\b/g, sev: 'medium' },
      { name: 'Erreur SQL', re: /\b(SQL(SyntaxError|STATE|Exception)|mysql_fetch|ORA-\d{5}|psycopg2|Incorrect syntax near|syntax error at or near)\b/g, sev: 'medium' },
      { name: 'Stack trace / chemin exposé', re: /(at\s+\S+\.js:\d+:\d+|Error:\s+.*\n\s+at\s|Traceback \(most recent call last\))/g, sev: 'medium' },
      { name: 'Identifiants bruteforce échoués', re: /Failed password for (\w+) from ([\d.]+)/g, sev: 'high' }
    ];
    const findings = [];
    for (const p of patterns) {
      const matches = [];
      let m;
      const re = new RegExp(p.re.source, p.re.flags.replace('g', '') + 'g');
      let i = 0;
      while ((m = re.exec(content)) && i < 30) { matches.push(m[0].slice(0, 120)); i++; }
      if (matches.length) findings.push({ type: p.name, severity: p.sev, count: matches.length, samples: matches.slice(0, 5) });
    }
    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    findings.sort((a, b) => (sevOrder[a.severity] || 9) - (sevOrder[b.severity] || 9));
    return { findings, total: findings.reduce((s, f) => s + f.count, 0) };
  }

  // Convenience : charger un fichier de log depuis un chemin local
  analyzeFile(filePath) {
    if (!fs.existsSync(filePath)) return { error: true, message: 'File not found: ' + filePath };
    const content = fs.readFileSync(filePath, 'utf8');
    return this.analyzeLog(content, filePath);
  }
}

module.exports = LogAnalyzer;
