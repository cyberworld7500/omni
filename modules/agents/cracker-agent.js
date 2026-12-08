/**
 * OMNI Cracker Agent V2 — craquage de hashes intelligent
 *
 * Senior :
 *   1. Réunir les hashs des findings précédents (SQLi, dumps, config, exfil)
 *   2. Identifier le format de CHAQUE hash (john/hashcat) via identifyHash()
 *   3. Grouper par format → craquer chaque groupe avec john (--format précis)
 *   4. hashcat en accéléré si dispo (mode GPU) ; john sinon
 *   5. Retour brute : plantext récupérés → findings critical
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { AgentBase } = require('./base');

class CrackerAgent extends AgentBase {
  constructor(opts = {}) { super({ name: 'cracker', ...opts }); }
  setConfig(cfg = {}) { this.wordlistDir = cfg.wordlistDir || process.env.HOME + '/pentest/wordlists'; return this; }

  async execute(target, ctx = {}) {
    const candidates = ctx.hashCandidates || [];
    const paths = ctx.hashFiles || [];
    const hashes = [...new Set([...candidates, ...this._readHashFiles(paths)].filter(Boolean))];
    if (!hashes.length) {
      this.log('Aucun hash à craquer fourni par les phases précédentes', 'warn');
      return { findings: [], logs: this.logLines, cracked: 0 };
    }

    const john = this.tool('john') || this.tool('/usr/sbin/john');
    const hashcat = this.tool('hashcat');
    if (!john && !hashcat) {
      this.addFinding({ severity: 'high', category: 'hash-candidates', title: `${hashes.length} hash(s) à craquer (john/hashcat absents — listés en evidence)`, data: { hashes: hashes.slice(0, 100) } });
      return { findings: this.findings, logs: this.logLines, cracked: 0 };
    }

    const wl = this._wordlist();
    const wlExists = wl && fs.existsSync(wl);
    const cracked = [];

    // Grouper par format identifié (john format) → un fichier par groupe
    const groups = new Map();
    for (const h of hashes) {
      const id = this.identifyHash(h);
      const key = id.john || 'raw-md5';
      if (!groups.has(key)) groups.set(key, []);
      if (groups.get(key).length < 500) groups.get(key).push(h);
    }

    for (const [fmt, list] of groups) {
      this.log(`🔓 Craquage ${list.length} hash(s) — format ${fmt}…`, 'step');
      const hashFile = path.join(this.outputDir, `hashes_${fmt}_${Date.now().toString(36)}.txt`);
      fs.writeFileSync(hashFile, list.join('\n'));

      let r;
      if (john) {
        r = await this.run(`${john} --wordlist=${wlExists ? wl : '/dev/null'} --format=${fmt} --pot=${this.outputDir}/john.pot ${hashFile} 2>&1 | tail -25`, { timeout: 900000 });
      } else if (hashcat) {
        const mode = this.identifyHash(list[0]).hashcat || '0';
        r = await this.run(`${hashcat} -m ${mode} -a 0 --potfile-path=${this.outputDir}/hashcat.potfile ${hashFile} ${wlExists ? wl : ''} 2>&1 | tail -25`, { timeout: 900000 });
      }

      // Collecter depuis pot / sortie
      const fromPot = this._readPot(this.outputDir, fmt);
      for (const c of fromPot) cracked.push(c);
      // Parse john alerte sortie directe (quand pot pas encore écrit)
      if (john && !fromPot.length) {
        const m = (r?.stdout || '').matchAll(/([A-Za-z0-9$./]{16,}):([^\s]+)/g);
        for (const x of m) cracked.push({ hash: x[1], password: x[2].trim() });
      } else if (hashcat && !fromPot.length) {
        const m = (r?.stdout || '').matchAll(/([a-f0-9]{16,}):(.+)/g);
        for (const x of m) cracked.push({ hash: x[1], password: x[2].trim() });
      }
    }

    // Dédoublonnage + rapport
    const unique = [...new Map(cracked.map(c => [c.hash, c])).values()];
    if (unique.length) {
      this.addFinding({
        severity: 'critical', category: 'hash-cracked', title: `${unique.length} hash(s) craqué(s) !`,
        detail: unique.slice(0, 20).map(c => `${c.hash.slice(0, 18)}… → ${c.password}`).join('\n').slice(0, 1500),
        target, evidence: JSON.stringify(unique.slice(0, 60)), data: { cracked: unique },
      });
    } else {
      this.addFinding({ severity: 'info', category: 'hash-crack', title: `${hashes.length} hash(s) non craqué(s) avec le dictionnaire actuel`, target });
    }

    return { findings: this.findings, logs: this.logLines, cracked: unique.length, crackPairs: unique };
  }

  _readHashFiles(paths) {
    const out = [];
    for (const hp of paths || []) {
      try { if (fs.existsSync(hp)) out.push(...fs.readFileSync(hp, 'utf8').split(/\r?\n/).map(l => l.trim()).filter(Boolean)); } catch { /* noop */ }
    }
    const all = [];
    for (const o of out) all.push(...o.split(/[,\s]+/));
    return all;
  }

  _readPot(outputDir, fmt) {
    const potFile = path.join(outputDir, 'john.pot');
    if (!fs.existsSync(potFile)) return [];
    const out = [];
    try {
      for (const line of fs.readFileSync(potFile, 'utf8').split('\n')) {
        const m = line.match(/^([^:]+):(.+)$/);
        if (m && m[2] !== '<disabled>') out.push({ hash: m[1].replace(/^\$[^$]+\$/, ''), password: m[2] });
      }
    } catch { /* noop */ }
    return out;
  }

  _wordlist() {
    const candidates = [
      this.wordlistDir + '/rockyou.txt',
      '/usr/share/wordlists/rockyou.txt',
      '/usr/share/seclists/Passwords/rockyou.txt',
      process.env.HOME + '/pentest/wordlists/2025-most-used-passwords.txt',
    ];
    return candidates.find(fs.existsSync) || null;
  }
}

module.exports = CrackerAgent;