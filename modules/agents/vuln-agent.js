/**
 * OMNI Vulnerability Agent V2 — scan ciblé selon le profil
 *
 * 1. NSE vuln sur les services réellement ouverts (pas -p- complet)
 * 2. Nuclei si web (templates CVE/misconfig/exposures), nikto si serveur web
 * 3. Corrélation version service → CVEs via l'index MSF local (msf-index)
 * 4. Détection CMS → wpscan (wordpress) si dispo
 * 5. signale les opportunités "0-day" (versions récentes sans vendors patchs)
 */
'use strict';

const { AgentBase } = require('./base');

class VulnAgent extends AgentBase {
  constructor(opts = {}) { super({ name: 'vuln', ...opts }); }

  async execute(target, ctx = {}) {
    const { profile = {} } = ctx;
    const host = profile.ip || this._normalize(target);
    const webApps = profile.webApps || [];
    const webPorts = webApps.map(w => w.port);
    const openPorts = Object.keys(profile.services || {}).map(x => +x);
    const nmap = this.tool('nmap');
    const nuclei = this.tool('nuclei');
    const nikto = this.tool('nikto');
    const wpscan = this.tool('wpscan');
    const tasks = [];

    // ── 1. NSE vuln sur les ports ouverts uniquement ─────────────────────
    if (nmap && openPorts.length) {
      tasks.push(this.run(`nmap -sV -Pn --script "vuln and safe" -p ${openPorts.join(',')} ${host} -oN ${this.outputDir}/nse_vuln_${this._slug(host)}.txt 2>/dev/null | grep -E "VULNERABLE|CVE-|CVSS|STATE|:\s+[A-Z]" | head -60`, { timeout: 480000 }));
    }

    // ── 2. Nuclei sur chaque app web ─────────────────────────────────────
    if (nuclei && (webApps.length || /^https?:\/\//i.test(target))) {
      const url = webApps[0]?.url || `${/^https/i.test(target) ? 'https' : 'http'}://${host}/`;
      tasks.push(this.run(`nuclei -u "${url}" -severity critical,high,medium -silent -timeout 10 -retries 1 2>/dev/null | head -80`, { timeout: 360000 }));
    }

    // ── 3. Nikto (serveur web) ───────────────────────────────────────────
    if (nikto && webApps.length) {
      tasks.push(this.run(`nikto -h "${webApps[0].url}" -nointeractive -Tuning 12345789x -maxtime 300s 2>&1 | grep -E "^\+ " | head -60`, { timeout: 330000 }));
    }

    // ── 4. wpscan si WordPress détecté ───────────────────────────────────
    if (wpscan && profile.cms === 'wordpress' && webApps.length) {
      tasks.push(this.run(`wpscan --url "${webApps[0].url}" --enumerate u,vp,vt,tt --plugins-detection passive --no-banner --disable-tls-checks --format cli 2>/dev/null | grep -iE "\[!\]|\[+\]|WordPress|Plugin|Theme|Vulnerab" | head -60`, { timeout: 420000 }));
    }

    const results = await this.runParallel(tasks, { concurrency: 2 });

    // ── Parsing des résultats ────────────────────────────────────────────
    const nseOut = results[0]?.stdout || '';
    for (const line of nseOut.split('\n')) {
      if (/\|.*(VULNERABLE|CVE-|MS[0-9]{2}-\d{3})/.test(line)) {
        const clean = line.replace(/\|_?/g, '').replace(/\s+/g, ' ').trim();
        this.addFinding({ severity: 'high', category: 'nse-vuln', title: clean.slice(0, 120), target: host, evidence: line });
      }
    }

    const nucleiOut = results[1]?.stdout || '';
    for (const line of nucleiOut.split('\n')) {
      const m = line.match(/\[(critical|high|medium|low)\]\s+(https?:\/\/\S+)\s+\|\s+([^|]+)/i);
      if (m) this.addFinding({ severity: m[1].toLowerCase(), category: 'nuclei', title: `[Nuclei] ${m[3].trim()}`, target: m[2], evidence: line });
    }

    const niktoOut = results[2]?.stdout || '';
    for (const line of niktoOut.split('\n')) {
      const m = line.match(/^\+ (OSVDB-\d+[^:]*):? (.*)/);
      if (m) this.addFinding({ severity: 'medium', category: 'nikto', title: `${m[1]}: ${m[2]}`, target: host, evidence: line });
    }

    const wpscanOut = results[3]?.stdout || '';
    for (const line of wpscanOut.split('\n')) {
      const m = line.match(/\[(!|i)\]\s+(.+)/);
      if (m && /vulnerab|vuln|exposed|affected|weak/i.test(line)) {
        this.addFinding({ severity: 'high', category: 'wpscan', title: `[wpscan] ${m[2].trim().slice(0, 120)}`, target: host, evidence: line });
      }
    }

    // ── 5. Corrélation version→CVE via index MSF local (0-day hunt) ─────
    await this._cveCorrelation(host, profile);

    return { findings: this.findings, logs: this.logLines };
  }

  async _cveCorrelation(host, profile) {
    try {
      const MsfIndex = require('../msf-index');
      const idx = new MsfIndex({});
      const stats = idx.getStats();
      if (!stats.ok || !stats.total) return;

      const services = Object.entries(profile.services || {}).map(([p, s]) => ({ port: +p, name: s.name, version: s.version }));
      const matched = [];
      for (const svc of services.slice(0, 12)) {
        try {
          const r = idx.matchService(svc.name, svc.version, { limit: 4 });
          if (r.count) {
            r.modules.forEach(m => matched.push({ port: svc.port, service: svc.name, module: m.fullname, rank: m.rank }));
          }
        } catch { /* noop */ }
      }
      const uni = [...new Map(matched.map(m => [m.module, m])).values()].sort((a, b) => RANK_ORDER[a.rank] - RANK_ORDER[b.rank]).slice(0, 20);
      if (uni.length) {
        this.addFinding({
          severity: 'high', category: 'msf-match', title: `${uni.length} module(s) MSF pertinents pour les services (corrélation versions)`,
          detail: uni.map(u => `• ${u.module} (${u.rank}) → ${u.service}:${u.port}`).join('\n').slice(0, 1500),
          target: host, data: { matches: uni },
        });
      }
    } catch (e) {
      this.log(`Corrélation MSF skip: ${e.message}`, 'warn');
    }
  }

  _slug(s) { return String(s).replace(/[^a-zA-Z0-9._-]/g, '_'); }
}

const RANK_ORDER = { excellent: 0, great: 1, good: 2, normal: 3, average: 4, low: 5, manual: 6 };

module.exports = VulnAgent;