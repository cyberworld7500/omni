const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

/**
 * Browser Forensics — capture & analyse des données de navigation
 *
 * Post-exploitation / forensique locale (host compromis ou poste autorisé) :
 *  - Profils navigateurs (Chrome/Chromium/Edge/Brave/Opera/Vivaldi/Firefox)
 *  - Bases SQLite qui traînent : History, Cookies, Login Data, Web Data, Top Sites...
 *  - Cookies, historique, autofill, téléchargements, signets, localStorage
 *
 * La lecture SQLite repose sur le binaire `sqlite3` quand il est présent ;
 * sinon un extracteur brut (chaînes ASCII/UTF-16) sert de repli fiable.
 */
class BrowserForensics {
  constructor(opts = {}) {
    this.outputDir = opts.outputDir || path.join(__dirname, '..', 'output', 'browser-forensics');
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });
    this.home = os.homedir();
  }

  // ── Chemins de profils navigateur ─────────────────────────────────────
  _profileDirs() {
    const candidates = [
      ['.config/google-chrome', 'chrome'], ['.config/chromium', 'chromium'],
      ['.config/microsoft-edge', 'edge'], ['.config/BraveSoftware/Brave-Browser', 'brave'],
      ['.config/opera', 'opera'], ['.config/vivaldi', 'vivaldi'],
      ['.config/chromium/Local State', null], ['.mozilla/firefox', 'firefox']
    ];
    const found = [];
    for (const [rel, name] of candidates) {
      const p = path.join(this.home, rel);
      if (fs.existsSync(p)) { try { found.push({ base: name || path.basename(rel), path: p, exists: true }); } catch {} }
    }
    return found;
  }

  // Découverte des profils réels (Desktop/Profile d'un navigateur Chromium)
  _enumerateProfiles(root) {
    if (!root || !fs.existsSync(root)) return [];
    let entries = [];
    try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch { return []; }
    const profiles = [];
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (e.name === 'Default' || e.name.startsWith('Profile')) {
        // Un profil Chromium = contient "Preferences" ou un sous-dossier
        const pref = path.join(root, e.name, 'Preferences');
        const localState = path.join(root, 'Local State');
        profiles.push({
          name: e.name, path: path.join(root, e.name),
          hasPreferences: fs.existsSync(pref), hasLocalState: fs.existsSync(localState)
        });
      }
    }
    return profiles;
  }

  locateProfiles() {
    const browsers = this._profileDirs();
    const detail = [];
    for (const b of browsers) {
      if (b.base === 'firefox') {
        // Chromium: sub-dossiers profile.ini / firefox: profiles sous .mozilla/firefox/*.default*
        try {
          const sub = fs.readdirSync(b.path, { withFileTypes: true });
          for (const s of sub) {
            if (!s.isDirectory()) continue;
            if (s.name.endsWith('.default') || s.name.endsWith('-release') || s.name.includes('.default')) {
              detail.push({ browser: 'firefox', profile: s.name, path: path.join(b.path, s.name) });
            }
          }
        } catch {}
      } else if (b.base === 'chromium' && b.path.endsWith('Local State')) {
        // déjà capté par google-chrome ; ignoré
      } else {
        const profs = this._enumerateProfiles(b.path);
        if (profs.length) {
          for (const p of profs) detail.push({ browser: b.base, profile: p.name, path: p.path, type: 'chromium' });
        } else {
          detail.push({ browser: b.base, profile: '(racine)', path: b.path, type: b.base });
        }
      }
    }
    return { found: detail.length ? detail : [], homescan: this.home };
  }

  // ── Liste des bases SQLite présentes dans un profil ───────────────────
  detectDatabases(profilePath) {
    const files = [];
    if (!profilePath || !fs.existsSync(profilePath)) return { profilePath, databases: [] };
    const known = [
      'History', 'Cookies', 'Login Data', 'Web Data', 'Top Sites', 'Visited Links',
      'Origin Bound Certs', 'Network Action Predictor', 'Media History',
      'Shared History', 'Shortcuts', 'Budget Database', 'Preferences'
    ];
    const walk = (dir) => {
      if (!fs.existsSync(dir)) return;
      let ents = []; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of ents) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) { walk(full); continue; }
        const lower = e.name.toLowerCase();
        if (lower.endsWith('.sqlite') || lower.endsWith('.db') || lower.endsWith('.sqlite3')) {
          try {
            files.push({ name: e.name, path: full, size: fs.statSync(full).size,
              kind: known.find((k) => e.name.startsWith(k)) || 'other' });
          } catch {}
        }
      }
    };
    walk(profilePath);
    // tri : connectés/connus d'abord
    files.sort((a, b) => (known.indexOf(a.kind) < 0 ? 1 : 0) - (known.indexOf(b.kind) < 0 ? 1 : 0));
    return { profilePath, databases: files };
  }

  // ── Lecteur SQLite (CLI) avec repli brut ──────────────────────────────
  _hasSqlite() {
    try { execFileSync('which', ['sqlite3'], { stdio: 'ignore' }); return true; } catch { return false; }
  }

  _runSqlite(dbPath, sql) {
    if (!this._hasSqlite()) return null;
    try {
      const out = execFileSync('sqlite3', ['-json', dbPath, sql], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
      return JSON.parse(out || '[]');
    } catch (e) { return null; }
  }

  // Repli : extraire les chaînes ASCII/UTF-16 lisibles d'un fichier
  _rawStrings(filePath, minLen = 4, maxItems = 4000) {
    try {
      const buf = fs.readFileSync(filePath);
      const out = [];
      let ascii = '';
      let utf16 = '';
      for (let i = 0; i < buf.length; i++) {
        const b = buf[i];
        if (b >= 32 && b < 127) ascii += String.fromCharCode(b);
        else { if (ascii.length >= minLen) out.push(ascii); ascii = ''; }
        if (i + 1 < buf.length) {
          const hi = buf[i + 1];
          if (b !== 0 && hi === 0 && b >= 32 && b < 127) { utf16 += String.fromCharCode(b); i++; }
          else { if (utf16.length >= minLen) out.push(utf16); utf16 = ''; }
        }
      }
      if (ascii.length >= minLen) out.push(ascii);
      if (utf16.length >= minLen) out.push(utf16);
      // Déduplique et nettoie URL/protocoles utiles
      const uniq = [...new Set(out)].filter((s) => /^[a-zA-Z0-9._\-:/?#[\]@!$&'()*+,;=% ]*$/.test(s));
      return uniq.slice(0, maxItems);
    } catch { return []; }
  }

  // ── Historique de navigation ──────────────────────────────────────────
  extractHistory(profilePath, opts = {}) {
    const db = path.join(profilePath, 'History');
    if (!fs.existsSync(db)) return { error: 'Aucune base History trouvée', profilePath };
    const limit = opts.limit || 2000;
    const rows = this._runSqlite(db, `SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ${limit}`);
    if (rows) {
      return { profilePath, count: rows.length, urls: rows.map((r) => ({
        url: r.url, title: r.title || '', visits: r.visit_count,
        lastVisit: this._chromeTime(r.last_visit_time)
      })) };
    }
    // Repli brut
    const strs = this._rawStrings(db);
    const urls = strs.filter((s) => /^https?:\/\//i.test(s)).map((s) => ({ url: s, visits: 1, title: '' }));
    return { profilePath, count: urls.length, urls, fallback: true };
  }

  _chromeTime(t) {
    if (!t) return null;
    // WebKit epoch (1601) en microsecondes → ms
    const ms = Math.floor(t / 1000) - 11644473600000;
    return new Date(ms).toISOString();
  }

  // ── Cookies ───────────────────────────────────────────────────────────
  extractCookies(profilePath, opts = {}) {
    const db = path.join(profilePath, 'Cookies');
    if (!fs.existsSync(db)) return { error: 'Aucune base Cookies trouvée', profilePath };
    const limit = opts.limit || 3000;
    const rows = this._runSqlite(db, `SELECT host_key, name, path, encrypted_value, expires_utc, is_secure FROM cookies ORDER BY host_key LIMIT ${limit}`);
    if (rows) {
      return { profilePath, count: rows.length, cookies: rows.map((r) => ({
        domain: r.host_key, name: r.name, path: r.path,
        valueEncrypted: r.encrypted_value && r.encrypted_value.length ? this._toB64(r.encrypted_value) : '',
        length: (r.encrypted_value || '').length, secure: !!r.is_secure,
        expires: r.expires_utc ? new Date(Math.max(0, r.expires_utc / 1000000 - 11644473600000)).toISOString() : null
      })) };
    }
    const strs = this._rawStrings(db);
    return { profilePath, count: 0, cookies: [], fallback: true, strings: strs.slice(0, 500) };
  }

  _toB64(buf) {
    try { return Buffer.from(buf).toString('base64'); } catch { return ''; }
  }

  // ── Autofill / Web Data ───────────────────────────────────────────────
  extractAutofill(profilePath, opts = {}) {
    const db = path.join(profilePath, 'Web Data');
    if (!fs.existsSync(db)) return { error: 'Aucune base Web Data trouvée', profilePath };
    const limit = opts.limit || 1000;
    const rows = this._runSqlite(db, `SELECT name, value, count FROM autofill ORDER BY count DESC LIMIT ${limit}`);
    if (rows) {
      return { profilePath, count: rows.length, autofill: rows.map((r) => ({ name: r.name, value: r.value, count: r.count })) };
    }
    const strs = this._rawStrings(db);
    return { profilePath, count: 0, autofill: [], fallback: true, strings: strs.slice(0, 800) };
  }

  // ── Téléchargements ───────────────────────────────────────────────────
  extractDownloads(profilePath, opts = {}) {
    const db = path.join(profilePath, 'History');
    if (!fs.existsSync(db)) return { error: 'Aucune base History trouvée', profilePath };
    const limit = opts.limit || 500;
    const sql = `SELECT target_path, tab_url, total_bytes, received_bytes, start_time, end_time FROM downloads ORDER BY start_time DESC LIMIT ${limit}`;
    const rows = this._runSqlite(db, sql);
    if (rows) {
      return { profilePath, count: rows.length, downloads: rows.map((r) => ({
        target: r.target_path, url: r.tab_url, total: r.total_bytes, received: r.received_bytes,
        start: this._chromeTime(r.start_time)
      })) };
    }
    return { profilePath, count: 0, downloads: [], fallback: true };
  }

  // ── Signets (bookmarks) ───────────────────────────────────────────────
  extractBookmarks(profilePath) {
    const f = path.join(profilePath, 'Bookmarks');
    if (!fs.existsSync(f)) return { error: 'Aucun fichier Bookmarks trouvé', profilePath };
    try {
      const data = JSON.parse(fs.readFileSync(f, 'utf8'));
      const out = [];
      const walk = (node) => {
        if (!node) return;
        if (node.type === 'url') out.push({ name: node.name, url: node.url, dateAdded: (new Date(node.date_added || 0)).toISOString() });
        if (node.children) node.children.forEach(walk);
      };
      if (data.roots) Object.values(data.roots).forEach(walk);
      return { profilePath, count: out.length, bookmarks: out };
    } catch (e) { return { error: 'Bookmarks JSON illisible: ' + e.message, profilePath }; }
  }

  // ── localStorage (LevelDB) — chaînes récupérables ─────────────────────
  extractLocalStorage(profilePath, opts = {}) {
    const base = path.join(profilePath, 'Local Storage', 'leveldb');
    if (!fs.existsSync(base)) return { error: 'Aucun dossier Local Storage/leveldb', profilePath };
    let entries = []; try { entries = fs.readdirSync(base); } catch { return { error: 'Impossible de lire le dossier leveldb', profilePath }; }
    const strings = [];
    for (const f of entries) {
      if (!/\.log$|\.ldb$/.test(f)) continue;
      const p = path.join(base, f);
      strings.push(...this._rawStrings(p, 2, 2000).map((s) => s.trim()).filter((s) => s.length >= 3));
    }
    const keys = [...new Set(strings)];
    return { profilePath, files: entries.length, count: keys.length, keys: keys.slice(0, (opts.limit || 2000)) };
  }

  // ── Capture complète d'un profil (agrégat) ────────────────────────────
  async captureProfile(profilePath, opts = {}) {
    const result = {
      profilePath,
      timestamp: new Date().toISOString(),
      databases: this.detectDatabases(profilePath).databases,
      history: this.extractHistory(profilePath, opts).urls || [],
      cookies: this.extractCookies(profilePath, opts).cookies || [],
      autofill: this.extractAutofill(profilePath, opts).autofill || [],
      downloads: this.extractDownloads(profilePath, opts).downloads || [],
      bookmarks: (this.extractBookmarks(profilePath).bookmarks || []),
      localStorage: this.extractLocalStorage(profilePath, opts).keys || []
    };
    // Persiste le dump
    const safe = String(path.basename(profilePath) || 'profile').replace(/[^a-zA-Z0-9_-]/g, '_');
    const file = path.join(this.outputDir, `${safe}_${Date.now()}.json`);
    fs.writeFileSync(file, JSON.stringify(result, null, 2));
    result.dumpFile = file;
    return result;
  }

  // Inventaire global : captures tous les profils détectés
  async captureAll(opts = {}) {
    const profiles = this.locateProfiles().found;
    const results = [];
    for (const p of profiles) {
      try { results.push(await this.captureProfile(p.path, opts)); } catch (e) { results.push({ profilePath: p.path, error: e.message }); }
    }
    return { scanned: profiles.length, results, findings: results.length };
  }
}

module.exports = BrowserForensics;