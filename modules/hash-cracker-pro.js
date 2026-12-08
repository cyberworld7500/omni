'use strict';

const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');
const crypto = require('crypto');

const HASH_SIGNATURES = {
  'MD5': { regex: /^[a-f0-9]{32}$/i, johnFormat: 'raw-md5', hashcatMode: 0, desc: 'MD5' },
  'SHA1': { regex: /^[a-f0-9]{40}$/i, johnFormat: 'raw-sha1', hashcatMode: 100, desc: 'SHA1' },
  'SHA256': { regex: /^[a-f0-9]{64}$/i, johnFormat: 'raw-sha256', hashcatMode: 1400, desc: 'SHA2-256' },
  'SHA512': { regex: /^[a-f0-9]{128}$/i, johnFormat: 'raw-sha512', hashcatMode: 1700, desc: 'SHA2-512' },
  'NTLM': { regex: /^[a-f0-9]{32}$/i, johnFormat: 'nt', hashcatMode: 1000, desc: 'NTLM' },
  'MD5-CRYPT': { regex: /^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$/, johnFormat: 'md5crypt', hashcatMode: 500, desc: 'md5crypt ($1$)' },
  'SHA256-CRYPT': { regex: /^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$/, johnFormat: 'sha256crypt', hashcatMode: 7400, desc: 'SHA256 Crypt' },
  'SHA512-CRYPT': { regex: /^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$/, johnFormat: 'sha512crypt', hashcatMode: 1800, desc: 'SHA512 Crypt' },
  'BCRYPT': { regex: /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/, johnFormat: 'bcrypt', hashcatMode: 3200, desc: 'bcrypt' },
  'MYSQL': { regex: /^\*[A-F0-9]{40}$/, johnFormat: 'mysql', hashcatMode: 300, desc: 'MySQL 4.1+' },
  'WORDPRESS': { regex: /^\$P\$[./A-Za-z0-9]{31}$/, johnFormat: 'phpass', hashcatMode: 400, desc: 'WordPress' },
  'DRUPAL7': { regex: /^\$S\$[./A-Za-z0-9]{52}$/, johnFormat: 'drupal7', hashcatMode: 7900, desc: 'Drupal 7' },
  'WPA2': { regex: /^[a-f0-9]{64}:[a-f0-9]{32}:[a-f0-9]{64}:/i, johnFormat: 'wpapsk', hashcatMode: 22000, desc: 'WPA2' },
  'POSTGRES': { regex: /^md5[0-9a-f]{32}$/i, johnFormat: 'postgres', hashcatMode: 0, desc: 'PostgreSQL MD5' },
  'BITCOIN': { regex: /^\$bitcoin\$/i, johnFormat: 'bitcoin', hashcatMode: 11300, desc: 'Bitcoin Wallet' },
  'ETHEREUM': { regex: /^\$ethereum\$/i, johnFormat: 'ethereum', hashcatMode: 15700, desc: 'Ethereum' },
  'KEEPASS': { regex: /^\$keepass\$/i, johnFormat: 'keepass', hashcatMode: 13400, desc: 'KeePass' },
  'HEX-32': { regex: /^[a-f0-9]{32}$/i, johnFormat: 'raw-md5', hashcatMode: 0, desc: 'Hex 32 (MD5/NTLM)' },
  'HEX-40': { regex: /^[a-f0-9]{40}$/i, johnFormat: 'raw-sha1', hashcatMode: 100, desc: 'Hex 40 (SHA1)' },
  'HEX-64': { regex: /^[a-f0-9]{64}$/i, johnFormat: 'raw-sha256', hashcatMode: 1400, desc: 'Hex 64 (SHA256)' },
  'HEX-128': { regex: /^[a-f0-9]{128}$/i, johnFormat: 'raw-sha512', hashcatMode: 1700, desc: 'Hex 128 (SHA512)' },
};

const HYDRA_SERVICES = {
  ssh: { port: 22, proto: 'ssh', desc: 'SSH' },
  ftp: { port: 21, proto: 'ftp', desc: 'FTP' },
  smtp: { port: 587, proto: 'smtp', desc: 'SMTP' },
  pop3: { port: 110, proto: 'pop3', desc: 'POP3' },
  imap: { port: 143, proto: 'imap', desc: 'IMAP' },
  'http-get': { port: 80, proto: 'http-get', desc: 'HTTP GET Auth' },
  'http-post-form': { port: 80, proto: 'http-post-form', desc: 'HTTP POST Login' },
  'https-get': { port: 443, proto: 'https-get', desc: 'HTTPS GET Auth' },
  'https-post-form': { port: 443, proto: 'https-post-form', desc: 'HTTPS POST Login' },
  mysql: { port: 3306, proto: 'mysql', desc: 'MySQL' },
  mssql: { port: 1433, proto: 'mssql', desc: 'MSSQL' },
  postgres: { port: 5432, proto: 'postgres', desc: 'PostgreSQL' },
  rdp: { port: 3389, proto: 'rdp', desc: 'RDP' },
  smb: { port: 445, proto: 'smb', desc: 'SMB' },
  ldap: { port: 389, proto: 'ldap', desc: 'LDAP' },
  snmp: { port: 161, proto: 'snmp', desc: 'SNMP' },
  telnet: { port: 23, proto: 'telnet', desc: 'Telnet' },
  vnc: { port: 5900, proto: 'vnc', desc: 'VNC' },
  redis: { port: 6379, proto: 'redis', desc: 'Redis' },
  mongodb: { port: 27017, proto: 'mongodb', desc: 'MongoDB' },
  cisco: { port: 23, proto: 'cisco', desc: 'Cisco' },
};

class HashCrackerPro {
  constructor(outputDir) {
    this.outputDir = outputDir || path.join(__dirname, '..', 'output', 'hash-cracker');
    this.sessions = new Map();
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
  }

  identifyHash(hash) {
    const trimmed = hash.trim();
    const matches = [];
    for (const [name, sig] of Object.entries(HASH_SIGNATURES)) {
      if (sig.regex.test(trimmed)) {
        matches.push({ name, desc: sig.desc, johnFormat: sig.johnFormat, hashcatMode: sig.hashcatMode, confidence: name.startsWith('HEX-') ? 'medium' : 'high', matched: trimmed.substring(0, 40) });
      }
    }
    try {
      const result = execSync(`echo "${trimmed.replace(/"/g,'\\"')}" | hashid -m -j 2>/dev/null || true`, { encoding: 'utf8', timeout: 5000, shell: true });
      const lines = result.split('\n');
      for (const line of lines) {
        const m = line.match(/^\s*\[\s*(\d+)\s*\]\s+(.+?)$/);
        if (m && !matches.find(x => x.hashcatMode === parseInt(m[1]))) {
          matches.push({ name: m[2].trim().toUpperCase().replace(/\s+/g,'-'), desc: m[2].trim(), hashcatMode: parseInt(m[1]), johnFormat: 'raw-' + m[2].trim().toLowerCase().replace(/\s+/g,'-'), confidence: 'medium', matched: '' });
        }
      }
    } catch (e) { /* hashid not installed */ }
    matches.sort((a, b) => { const o = { high: 0, medium: 1, low: 2 }; return (o[a.confidence] || 3) - (o[b.confidence] || 3); });
    return matches.length > 0 ? matches : [{ name: 'UNKNOWN', desc: 'Format inconnu', johnFormat: 'auto', hashcatMode: -1, confidence: 'low', matched: trimmed.substring(0, 40) }];
  }

  _findBinary(names) {
    for (const n of names) {
      const paths = [`/usr/sbin/${n}`, `/usr/bin/${n}`, `/usr/local/bin/${n}`, `/snap/bin/${n}`, `/opt/${n}/run/${n}`];
      for (const p of paths) { if (fs.existsSync(p)) return p; }
      try { return execSync(`which ${n}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch {}
    }
    return null;
  }

  startJohn(opts = {}) {
    const id = 'john_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex');
    const sessionDir = path.join(this.outputDir, id);
    fs.mkdirSync(sessionDir, { recursive: true });

    let hashFile = opts.hashFile;
    if (!hashFile || !fs.existsSync(hashFile)) {
      hashFile = path.join(sessionDir, 'hashes.txt');
      fs.writeFileSync(hashFile, (opts.hash || '').trim() + '\n');
    }

    const potFile = path.join(sessionDir, 'john.pot');
    const johnBin = this._findBinary(['john']);
    if (!johnBin) return { error: true, message: 'John the Ripper not found' };

    const args = [`--session=${id}`, `--pot=${potFile}`];
    if (opts.format && opts.format !== 'auto') args.push(`--format=${opts.format}`);
    
    if (opts.mode === 'incremental') {
      args.push('--incremental');
    } else if (opts.mode === 'single') {
      args.push('--single');
    } else {
      const wl = opts.wordlist || '/home/mass/pentest/wordlists/rockyou.txt';
      if (fs.existsSync(wl)) {
        args.push(`--wordlist=${wl}`);
        if (opts.rules) args.push(`--rules=${opts.rules}`);
      } else {
        args.push('--incremental');
      }
    }
    args.push(hashFile);

    const proc = spawn(johnBin, args, { cwd: sessionDir, stdio: ['ignore', 'pipe', 'pipe'] });
    const session = { id, type: 'john', proc, potFile, sessionDir, format: opts.format || 'auto', mode: opts.mode || 'wordlist', startTime: Date.now(), status: 'running', cracked: 0, results: [], logs: [] };

    proc.stdout.on('data', (d) => {
      const txt = d.toString(); session.logs.push({ time: Date.now(), text: txt });
      const m = txt.match(/(\d+)g\s/); if (m) session.cracked = parseInt(m[1]);
    });
    proc.stderr.on('data', (d) => { session.logs.push({ time: Date.now(), text: d.toString() }); });
    proc.on('close', (code) => {
      session.status = code === 0 ? 'completed' : 'stopped'; session.exitCode = code; session.endTime = Date.now();
      if (fs.existsSync(potFile)) {
        session.results = fs.readFileSync(potFile, 'utf8').trim().split('\n').filter(Boolean).map(l => { const p = l.split(':'); return { hash: p.slice(0, -1).join(':'), password: p[p.length - 1] }; });
        session.cracked = session.results.length;
      }
      setTimeout(() => { try { fs.rmSync(sessionDir, { recursive: true }); } catch {} this.sessions.delete(id); }, 600000);
    });
    proc.on('error', (e) => { session.status = 'error'; session.error = e.message; });
    this.sessions.set(id, session);
    return { id, format: opts.format || 'auto' };
  }

  getJohnStatus(id) {
    const s = this.sessions.get(id);
    if (!s) return null;
    return { id: s.id, status: s.status, format: s.format, mode: s.mode, startTime: s.startTime, elapsed: Date.now() - s.startTime, cracked: s.cracked, results: s.results, error: s.error };
  }

  stopJohn(id) {
    const s = this.sessions.get(id);
    if (!s) return false;
    try { s.proc.kill('SIGINT'); setTimeout(() => { try { if (s.proc.exitCode === null) s.proc.kill('SIGTERM'); } catch {} }, 5000); } catch {}
    return true;
  }

  startHydra(opts = {}) {
    if (!opts.target) return { error: true, message: 'Target required' };
    const svc = HYDRA_SERVICES[opts.service] || HYDRA_SERVICES['ssh'];
    const id = 'hydra_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex');
    const sessionDir = path.join(this.outputDir, id);
    fs.mkdirSync(sessionDir, { recursive: true });

    const resultFile = path.join(sessionDir, 'hydra_results.txt');
    const hydraBin = this._findBinary(['hydra']);
    if (!hydraBin) return { error: true, message: 'THC Hydra not found' };

    const port = opts.port || svc.port;
    const args = ['-I', '-f', `-t`, String(opts.threads || 16), `-s`, String(port), `-o`, resultFile];
    if (opts.username) { args.push('-l', opts.username); } else if (opts.userFile && fs.existsSync(opts.userFile)) { args.push('-L', opts.userFile); } else { args.push('-l', 'admin'); }
    if (opts.password) { args.push('-p', opts.password); } else if (opts.passwordFile && fs.existsSync(opts.passwordFile)) { args.push('-P', opts.passwordFile); } else { const d = '/home/mass/pentest/wordlists/common.txt'; args.push('-P', fs.existsSync(d) ? d : '/home/mass/pentest/wordlists/rockyou.txt'); }
    if (opts.extraArgs) args.push(opts.extraArgs);
    args.push(`${svc.proto}://${opts.target}`);

    const proc = spawn(hydraBin, args, { cwd: sessionDir, stdio: ['ignore', 'pipe', 'pipe'] });
    const session = { id, type: 'hydra', proc, target: opts.target, service: opts.service, port, resultFile, sessionDir, startTime: Date.now(), status: 'running', found: [], logs: [] };

    proc.stdout.on('data', (d) => {
      const txt = d.toString(); session.logs.push({ time: Date.now(), text: txt });
      const fm = txt.match(/login:\s+(\S+)\s+password:\s+(.+)/);
      if (fm) session.found.push({ login: fm[1], password: fm[2].trim(), time: Date.now() });
    });
    proc.stderr.on('data', (d) => { const txt = d.toString(); session.logs.push({ time: Date.now(), text: txt }); });
    proc.on('close', (code) => {
      session.status = 'completed'; session.exitCode = code; session.endTime = Date.now();
      if (fs.existsSync(resultFile)) {
        const content = fs.readFileSync(resultFile, 'utf8');
        const found = content.match(/login:\s+(\S+)\s+password:\s+(.+)/g);
        if (found) session.found = found.map(f => { const m = f.match(/login:\s+(\S+)\s+password:\s+(.+)/); return { login: m[1], password: m[2].trim() }; });
      }
      setTimeout(() => { try { fs.rmSync(sessionDir, { recursive: true }); } catch {} this.sessions.delete(id); }, 600000);
    });
    proc.on('error', (e) => { session.status = 'error'; session.error = e.message; });
    this.sessions.set(id, session);
    return { id, target: opts.target, service: opts.service, port };
  }

  getHydraStatus(id) {
    const s = this.sessions.get(id);
    if (!s) return null;
    return { id: s.id, status: s.status, target: s.target, service: s.service, port: s.port, elapsed: Date.now() - s.startTime, found: s.found, error: s.error };
  }

  stopHydra(id) {
    const s = this.sessions.get(id);
    if (!s) return false;
    try { s.proc.kill('SIGINT'); setTimeout(() => { try { if (s.proc.exitCode === null) s.proc.kill('SIGTERM'); } catch {} }, 5000); } catch {}
    return true;
  }

  listWordlists() {
    const wl = [];
    const bases = ['/home/mass/pentest/wordlists', '/usr/share/wordlists', '/usr/share/seclists/Passwords', '/usr/share/dict'];
    for (const base of bases) {
      if (!fs.existsSync(base)) continue;
      try {
        for (const e of fs.readdirSync(base, { withFileTypes: true })) {
          if (e.isFile() && /\.(txt|lst|dict)$/i.test(e.name)) {
            const fp = path.join(base, e.name);
            wl.push({ name: e.name, path: fp, size: fs.statSync(fp).size });
          }
        }
      } catch {}
    }
    return wl.sort((a, b) => b.size - a.size).slice(0, 40);
  }

  getServices() {
    return Object.entries(HYDRA_SERVICES).map(([k, v]) => ({ id: k, name: v.desc, port: v.port }));
  }

  importHashes(text) {
    const lines = text.trim().split('\n').filter(Boolean);
    const results = [];
    for (const line of lines) {
      const h = line.trim();
      const id = this.identifyHash(h);
      results.push({ hash: h.substring(0, 60), format: id[0].name, confidence: id[0].confidence });
    }
    return { total: results.length, uniqueFormats: [...new Set(results.map(r => r.format))], results };
  }

  // ═══════════════════════════════════════════════════════════════════════
  // Génération & vérification de hash (complément au cracking)
  // ═══════════════════════════════════════════════════════════════════════

  // Algos purs via node:crypto — aucun binaire requis
  static PURE_ALGOS() {
    return { md5: 'MD5', sha1: 'SHA1', sha224: 'SHA2-224', sha256: 'SHA2-256', sha384: 'SHA2-384', sha512: 'SHA2-512', sha3_256: 'SHA3-256', sha3_512: 'SHA3-512', ripemd160: 'RIPEMD-160' };
  }

  // Hash d'un texte pour une liste d'algos. retourne {algo: {hash, name, hex}}
  generateHashes(plaintext, algos = null) {
    if (plaintext === undefined || plaintext === null) return { error: true, message: 'plaintext required' };
    const text = String(plaintext);
    const wanted = algos === null || algos === 'all' ? null : (Array.isArray(algos) ? algos : [algos]);
    const out = { plaintext: text, results: [] };

    for (const [fn, name] of Object.entries(HashCrackerPro.PURE_ALGOS())) {
      if (wanted && !wanted.map(String).map(s => s.toLowerCase()).includes(fn.toLowerCase())) continue;
      try {
        const hash = crypto.createHash(fn).update(text, 'utf8').digest('hex');
        out.results.push({ algo: fn, name, hash, format: 'hex' });
      } catch { /* algo indisponible */ }
    }

    // NTLM : MD4 de l'UTF-16LE
    if (!wanted || wanted.some(a => String(a).toLowerCase() === 'ntlm')) {
      try {
        const ntlm = crypto.createHash('md4').update(Buffer.from(text, 'utf16le')).digest('hex');
        out.results.push({ algo: 'ntlm', name: 'NTLM', hash: ntlm, format: 'hex' });
      } catch { /* MD4 non dispo dans cet OpenSSL */ }
    }

    // MySQL 4.1+ : '*' + SHA1(SHA1(password))
    if (!wanted || wanted.some(a => String(a).toLowerCase() === 'mysql')) {
      const sha1 = (s) => crypto.createHash('sha1').update(s).digest();
      const mysql = '*' + sha1(sha1(text)).toString('hex').toUpperCase();
      out.results.push({ algo: 'mysql', name: 'MySQL 4.1+', hash: mysql, format: 'hex' });
    }

    // LM (télégraphique : deux portions 7 octets de l'uppercase ASCII, DES)
    if (!wanted || wanted.some(a => String(a).toLowerCase() === 'lm')) {
      out.results.push({ algo: 'lm', name: 'LM', hash: this._lmHash(text), format: 'hex' });
    }

    // PBKDF2 (configurable)
    if (!wanted || wanted.some(a => String(a).toLowerCase() === 'pbkdf2')) {
      const iters = 600000;
      const salt = crypto.randomBytes(16).toString('hex');
      const derived = crypto.pbkdf2Sync(text, salt, iters, 32, 'sha256').toString('hex');
      out.results.push({ algo: 'pbkdf2', name: 'PBKDF2-SHA256', hash: `pbkdf2$sha256$${iters}$${salt}$${derived}`, format: 'modular', iterations: iters });
    }

    // DES-CRYPT ($1$) via mkpasswd/htpasswd si dispo — sinon marqué non-supporté
    if (!wanted || wanted.some(a => String(a).toLowerCase() === 'md5crypt' || String(a).toLowerCase() === 'sha256crypt' || String(a).toLowerCase() === 'sha512crypt' || String(a).toLowerCase() === 'bcrypt')) {
      const crypt = this._cryptHash(text, wanted);
      out.results.push(...crypt);
    }

    return out;
  }

  _lmHash(text) {
    // LM : des clés de 7 octets (majuscules, tronquées à 14) chiffrées via DES en mode ECB
    const pure = Buffer.from(text.toUpperCase(), 'ascii');
    const padded = Buffer.alloc(14);
    pure.copy(padded);
    let out = '';
    try {
      for (let i = 0; i < 2; i++) {
        const keyBytes = padded.slice(i * 7, i * 7 + 7);
        // construire la clé DES 64 bits (56 bits utiles + parité)
        const key56 = Buffer.alloc(8);
        const b = keyBytes;
        key56[0] = b[0];
        key56[1] = ((b[0] << 7) & 0x80) | (b[1] >> 1);
        key56[2] = ((b[1] << 6) & 0x80) | (b[2] >> 2);
        key56[3] = ((b[2] << 5) & 0x80) | (b[3] >> 3);
        key56[4] = ((b[3] << 4) & 0x80) | (b[4] >> 4);
        key56[5] = ((b[4] << 3) & 0x80) | (b[5] >> 5);
        key56[6] = ((b[5] << 2) & 0x80) | (b[6] >> 6);
        key56[7] = (b[6] << 1) & 0x80;
        // parité
        for (let j = 0; j < 8; j++) key56[j] |= ((key56[j].toString(2).padStart(8, '0').split('1').length - 1) % 2 === 0 ? 0 : 1);
        const cipher = crypto.createCipheriv('des-ecb', key56, null);
        const enc = Buffer.concat([cipher.update('KGS!@#$%'), cipher.final()]);
        out += enc.toString('hex');
      }
      return out.toUpperCase();
    } catch {
      return 'LM_NOT_SUPPORTED (DES-ECB absent de cet OpenSSL)';
    }
  }

  _cryptHash(text, wanted) {
    // Recherche mkpasswd (whois) puis htpasswd (apache2-utils)
    let bin = null;
    for (const n of ['mkpasswd', 'htpasswd']) {
      try { const r = execSync(`which ${n}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); if (r) { bin = r; break; } } catch { /* noop */ }
    }
    const results = [];
    if (!bin) {
      // htpasswd seule supporte -m -s -B
      if (this._findBinary(['htpasswd'])) {
        bin = this._findBinary(['htpasswd']);
      } else {
        if (!wanted || ['md5crypt', 'sha256crypt', 'sha512crypt', 'bcrypt'].some(a => String(a).toLowerCase().includes(wanted.map(String).map(s => s.toLowerCase())[0] || ''))) {
          results.push({ algo: 'crypt', name: 'MD5CRYPT/SHA/bcrypt', hash: 'NOT_SUPPORTED (mkpasswd/htpasswd introuvables)', format: 'modular' });
        }
        return results;
      }
    }
    // mkpasswd: -m md5, -5 sha256, -6 sha512, -B bcrypt
    try {
      if (bin.endsWith('mkpasswd')) {
        if (!wanted || wanted.some(a => String(a).toLowerCase() === 'md5crypt')) {
          const h = execSync(`"${bin}" -m md5 "${text.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();
          results.push({ algo: 'md5crypt', name: 'md5crypt ($1$)', hash: h, format: 'modular' });
        }
        if (!wanted || wanted.some(a => String(a).toLowerCase() === 'sha256crypt')) {
          const h = execSync(`"${bin}" -5 "${text.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();
          results.push({ algo: 'sha256crypt', name: 'SHA256 Crypt ($5$)', hash: h, format: 'modular' });
        }
        if (!wanted || wanted.some(a => String(a).toLowerCase() === 'sha512crypt')) {
          const h = execSync(`"${bin}" -6 "${text.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();
          results.push({ algo: 'sha512crypt', name: 'SHA512 Crypt ($6$)', hash: h, format: 'modular' });
        }
        if (!wanted || wanted.some(a => String(a).toLowerCase() === 'bcrypt')) {
          const h = execSync(`"${bin}" -B "${text.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();
          results.push({ algo: 'bcrypt', name: 'bcrypt ($2b$)', hash: h, format: 'modular' });
        }
      } else {
        // htpasswd ne fait que -c pour créer un fichier ; on lit l'entrée
        if (!wanted || wanted.some(a => ['bcrypt', 'sha512crypt'].includes(String(a).toLowerCase()))) {
          const tmp = path.join(this.outputDir || '/tmp', 'htpw_' + Date.now());
          execSync(`printf '%s\\n' "${text.replace(/"/g, '\\"')}" | "${bin}" -bBc "${tmp}" b >/dev/null 2>&1`, { encoding: 'utf8' });
          if (fs.existsSync(tmp)) {
            const line = fs.readFileSync(tmp, 'utf8').trim().split('\n')[0];
            const h = line.split(':')[1];
            results.push({ algo: 'bcrypt', name: 'bcrypt ($2y$)', hash: h || 'ERR', format: 'modular' });
            fs.unlinkSync(tmp);
          }
        }
      }
    } catch (e) {
      results.push({ algo: 'crypt', name: 'crypt', hash: 'ERROR: ' + e.message, format: 'modular' });
    }
    return results;
  }

  // Vérifier si un hash correspond à un mot de passe donné
  verifyHash(hash, plaintext, algo = null) {
    let candidate = String(hash).trim();
    const gen = this.generateHashes(plaintext, algo ? [algo] : null);
    for (const r of gen.results) {
      const h = String(r.hash).trim();
      // comparaison exacte (hex/mysql) ou structurelle pour les modular ($1$ etc.)
      if (h === candidate) return { ok: true, algo: r.algo, matched: r.name };
      // pour les margissuses ($1$/bcrypt...) on peut re-hacher si algo donné et on compare par hash
      if (algo && (algo === 'md5crypt' || algo === 'bcrypt' || algo === 'sha256crypt' || algo === 'sha512crypt')) {
        // crypt: on ne peut pas dé-hacher ; on compare seulement si génération == cible
        // (verify réel nécessite de re-crypter avec le sel — fait via cryptCheck ci-dessous)
      }
    }
    // bcrypt/crypt : re-crypter le clair avec le sel extrait de la cible pour vérifier
    if (candidate.startsWith('$2')) {
      return { ok: this._cryptCheck(candidate, plaintext), algo: 'bcrypt' };
    }
    if (candidate.startsWith('$6$')) return { ok: this._cryptCheck(candidate, plaintext), algo: 'sha512crypt' };
    if (candidate.startsWith('$5$')) return { ok: this._cryptCheck(candidate, plaintext), algo: 'sha256crypt' };
    if (candidate.startsWith('$1$')) return { ok: this._cryptCheck(candidate, plaintext), algo: 'md5crypt' };
    return { ok: false };
  }

  _cryptCheck(hash, plaintext) {
    // Extrait le sel et re-crypte via mkpasswd --salt
    const sel = hash.split('$')[2];
    if (!sel) return false;
    try {
      let bin = null;
      for (const n of ['mkpasswd', 'htpasswd']) { try { const r = execSync(`which ${n}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); if (r) { bin = r; break; } } catch {} }
      if (!bin) return false;
      if (bin.endsWith('mkpasswd')) {
        let flag = '-m';
        if (hash.startsWith('$6$')) flag = '-6';
        else if (hash.startsWith('$5$')) flag = '-5';
        else if (hash.startsWith('$2')) flag = '-B';
        const out = execSync(`"${bin}" ${flag} --salt="${sel}" "${plaintext.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();
        return out === hash;
      } else {
        // htpasswd : comparer via bcrypt comparer (pas de sel explicite) → approximation
        return false;
      }
    } catch { return false; }
  }

  // Cracking hors-ligne : vérifier une wordlist contre des hash cibles
  hashWordlist(wordlistPath, targetHashes, algo = null) {
    if (!fs.existsSync(wordlistPath)) return { error: true, message: 'wordlist not found: ' + wordlistPath };
    const targets = (Array.isArray(targetHashes) ? targetHashes : String(targetHashes).split('\n')).map((h) => String(h).trim()).filter(Boolean);
    if (!targets.length) return { error: true, message: 'no target hashes' };

    const found = [];
    let tested = 0;
    const lines = fs.readFileSync(wordlistPath, 'utf8').split('\n');

    for (const word of lines) {
      const w = word.trim();
      if (!w) continue;
      tested++;
      const gen = this.generateHashes(w, algo ? [algo] : null);
      for (const r of gen.results) {
        if (targets.includes(String(r.hash).trim())) {
          found.push({ password: w, algo: r.algo, hash: r.hash });
        }
      }
      if (tested % 5000 === 0) this._wordlistProgress = tested; // hook pour GUI
      if (found.length >= (this._wordlistMaxFound || 100)) break;
    }

    return { tested, cracked: found.length, found, progressPct: Math.round((tested / lines.length) * 100) };
  }
}

module.exports = HashCrackerPro;
