/**
 * OMNI Agent Base — infrastructure commune à tous les agents spécialisés
 * Fournit : détection d'outils, exécution de commandes avec timeout, logging,
 * enregistrement de findings structurés, helpers de parsing (nmap/http/hash).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');

// ── Détection d'outils (cache unique, scanne aussi hors PATH) ─────────────
const TOOL_CACHE = new Map();
const EXTRA_DIRS = ['/usr/sbin', '/sbin', '/usr/local/sbin', '/usr/local/bin', '/usr/bin', '/bin',
  path.join(process.env.HOME || '/home', 'go', 'bin'), path.join(process.env.HOME || '/home', '.local', 'bin')];

function whichTool(name, { force = false } = {}) {
  if (TOOL_CACHE.has(name) && !force) return TOOL_CACHE.get(name);
  let found = null;
  // 1. PATH standard
  try {
    const out = execSync(`command -v ${name} 2>/dev/null`, { timeout: 3000, encoding: 'utf8' });
    const p = String(out).trim().split('\n')[0];
    if (p && fs.existsSync(p)) found = p;
  } catch { /* not in PATH */ }
  // 2. Scan des répertoires connus (john vit dans /usr/sbin hors PATH, etc.)
  if (!found) {
    for (const dir of EXTRA_DIRS) {
      try {
        const full = path.join(dir, name);
        if (fs.existsSync(full)) { found = full; break; }
      } catch { /* noop */ }
    }
  }
  TOOL_CACHE.set(name, found);
  return found;
}

class AgentBase {
  constructor(opts = {}) {
    this.name = opts.name || 'agent';
    this.outputDir = opts.outputDir || path.join(process.cwd(), 'output', 'campaign');
    this.timeout = opts.timeout || 300000; // 5 min par défaut
    this.wordlistDir = opts.wordlistDir || path.join(process.env.HOME || '.', 'pentest', 'wordlists');
    this.findings = [];
    this.logLines = [];
    this.tools = {}; // { toolName: pathOrNull }
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  tool(name, ...fallbacks) {
    if (this.tools[name]) return this.tools[name];
    const hit = whichTool(name) || fallbacks.map(whichTool).find(Boolean);
    this.tools[name] = hit || null;
    return hit || null;
  }

  // ── Wordlists & fichiers auxiliaires ────────────────────────────────────
  // _wl(name)        → renvoie le chemin d'une wordlist (wordlistDir puis ~/pentest/wordlists)
  // _fallbackFile()  → écrit un petit fichier local si la wordlist est absente (rafraîchissable)
  _wl(name) {
    for (const dir of [this.wordlistDir, path.join(process.env.HOME || '.', 'pentest', 'wordlists'), path.join('/usr', 'share', 'wordlists')]) {
      try { const full = path.join(dir, name); if (fs.existsSync(full)) return full; } catch { /* noop */ }
    }
    return null;
  }

  _fallbackFile(file, content) {
    try {
      if (!fs.existsSync(file)) {
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, content, 'utf8');
      }
      return file;
    } catch { return null; }
  }

  log(msg, level = 'info') {
    const line = { ts: Date.now(), agent: this.name, level, msg };
    this.logLines.push(line);
    if (typeof this._onLog === 'function') this._onLog(line);
    return line;
  }

  addFinding(f) {
    const finding = {
      id: `${this.name}-${this.findings.length + 1}-${Date.now().toString(36)}`,
      agent: this.name,
      ts: Date.now(),
      severity: f.severity || 'info', // critical > high > medium > low > info
      category: f.category || 'general',
      title: f.title || 'Finding',
      detail: f.detail || '',
      target: f.target || '',
      evidence: f.evidence || '',
      data: f.data || null,
    };
    this.findings.push(finding);
    if (typeof this._onFinding === 'function') this._onFinding(finding);
    return finding;
  }

  /**
   * Exécute une commande avec timeout, capture stdout/stderr.
   * Retourne { code, stdout, stderr, ok, timedOut, cmd }
   */
  run(cmd, { timeout = this.timeout, env = {}, cwd = this.outputDir, sudo = false, silent = false } = {}) {
    const finalCmd = sudo ? `echo "${process.env.SUDO_PASS || ''}" | sudo -S ${cmd}` : cmd;
    return new Promise((resolve) => {
      if (!silent) this.log(`$ ${finalCmd}`, 'cmd');
      const started = Date.now();
      let proc;
      try {
        proc = spawn('/bin/bash', ['-c', finalCmd], {
          cwd, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (e) {
        return resolve({ code: -1, stdout: '', stderr: e.message, ok: false, timedOut: false, cmd: finalCmd });
      }
      let stdout = '', stderr = '';
      const t = setTimeout(() => {
        this.log(`⏱️  timeout après ${Math.round(timeout / 1000)}s — kill de la commande`, 'warn');
        try { proc.kill('SIGKILL'); } catch { /* noop */ }
      }, timeout);
      proc.stdout.on('data', d => { stdout += d.toString(); });
      proc.stderr.on('data', d => { stderr += d.toString(); });
      proc.on('close', (code) => {
        clearTimeout(t);
        const duration = Date.now() - started;
        resolve({ code, stdout, stderr, ok: code === 0, timedOut: duration >= timeout, cmd: finalCmd, duration });
      });
      proc.on('error', (e) => {
        clearTimeout(t);
        resolve({ code: -1, stdout, stderr: e.message, ok: false, timedOut: false, cmd: finalCmd });
      });
    });
  }

  /**
   * Exécute plusieurs commandes en parallèle (limité), retourne les résultats.
   */
  async runParallel(cmds, { concurrency = 4, timeout } = {}) {
    const results = [];
    let idx = 0;
    const worker = async () => {
      while (idx < cmds.length) {
        const i = idx++;
        results[i] = await this.run(cmds[i], { timeout });
      }
    };
    const workers = Array.from({ length: Math.min(concurrency, cmds.length) }, worker);
    await Promise.all(workers);
    return results;
  }

  // ── Helpers de parsing (métier pentest) ────────────────────────────────

  /** Parse la sortie du scan nmap -oN : { ports: [{port, service, version, state}], os, up } */
  parseNmap(out) {
    const ports = [];
    for (const line of String(out || '').split('\n')) {
      const m = line.match(/^(\d+)\/tcp\s+(\S+)\s+(\S+?)(?:\s+(.*))?$/);
      if (m) ports.push({ port: +m[1], state: m[2], service: m[3], version: (m[4] || '').trim() });
    }
    const osLine = String(out || '').match(/OS details:\s*(.+)/);
    const upLine = String(out || '').match(/(\d+) hosts? up/);
    return { ports, os: osLine ? osLine[1].trim() : null, up: upLine ? +upLine[1] : (ports.length ? 1 : 0) };
  }

  /** Détection heuristique du type de hash (john/hashcat) */
  identifyHash(h) {
    const t = String(h).trim();
    if (/^\$2[aby]\$/.test(t)) return { type: 'bcrypt', john: 'bcrypt', hashcat: '3200' };
    if (/^\$6\$/.test(t)) return { type: 'sha512crypt', john: 'sha512crypt', hashcat: '1800' };
    if (/^\$5\$/.test(t)) return { type: 'sha256crypt', john: 'sha256crypt', hashcat: '7400' };
    if (/^\$1\$/.test(t)) return { type: 'md5crypt', john: 'md5crypt', hashcat: '500' };
    if (/^\$apr1\$/.test(t)) return { type: 'apr1', john: 'md5crypt-long', hashcat: '1600' };
    if (/^\$P\$|^\$H\$/.test(t)) return { type: 'phpass', john: 'phpass', hashcat: '400' };
    if (t.length === 32 && /^[a-f0-9]{32}$/i.test(t)) return { type: 'md5', john: 'raw-md5', hashcat: '0' };
    if (t.length === 40 && /^[a-f0-9]{40}$/i.test(t)) return { type: 'sha1', john: 'raw-sha1', hashcat: '100' };
    if (t.length === 41 && t.startsWith('*')) return { type: 'mysql-sha1', john: 'mysql-sha1', hashcat: '300' };
    if (t.length === 64 && /^[a-f0-9]{64}$/i.test(t)) return { type: 'sha256', john: 'raw-sha256', hashcat: '1400' };
    if (t.length === 128 && /^[a-f0-9]{128}$/i.test(t)) return { type: 'sha512', john: 'raw-sha512', hashcat: '1700' };
    if (t.startsWith('$NT$')) return { type: 'ntlm', john: 'nt', hashcat: '1000' };
    if (/^[a-f0-9]{32}:[0-9a-f]{8}$/i.test(t)) return { type: 'ntlm', john: 'nt', hashcat: '1000' };
    return { type: 'unknown', john: 'raw-md5', hashcat: '0' };
  }

  /** Détecte si une cible est une IP privée / réseau local */
  isInternal(host) {
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01]))\./.test(String(host || ''))
      || /^(127\.|localhost$)/.test(String(host || ''));
  }

  /** Détecte les ports web standard */
  isWebPort(p) {
    return [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 9443, 8001, 8081, 8888, 7001, 8082].includes(+p);
  }

  _normalize(t) { let s = String(t).trim(); s = s.replace(/^https?:\/\//, ''); return s.split('/')[0].split('#')[0]; }
  _slug(s) { return String(s).replace(/[^a-zA-Z0-9._-]/g, '_'); }

  /**
   * Interface exécutée par le moteur de campagne. À surcharger.
   * @param {string} target  cible normalisée (ip/domaine/url)
   * @param {object} ctx     contexte partagé (profile, ports, services, findings, config, playbook…)
   */
  async execute(target, ctx = {}) {
    throw new Error(`${this.name}: method execute() not implemented`);
  }
}

module.exports = { AgentBase, whichTool, EXTRA_DIRS };