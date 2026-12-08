#!/usr/bin/env node
const axios = require('axios');
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class PassiveRecon {
  constructor(c = {}) {
    this.cfg = {
      shodanKey: c.shodanKey || process.env.SHODAN_API_KEY,
      censysId: c.censysId || process.env.CENSYS_API_ID,
      censysSecret: c.censysSecret || process.env.CENSYS_API_SECRET,
      securityTrailsKey: c.securityTrailsKey || process.env.SECURITYTRAILS_API_KEY,
      outputDir: c.outputDir || path.join(__dirname, '..', 'intel', 'passive'),
    };
    if (!fs.existsSync(this.cfg.outputDir)) fs.mkdirSync(this.cfg.outputDir, { recursive: true });
    this._last = 0;
  }
  async _th() { const n = Date.now(); if (n - this._last < 1100) await new Promise(r => setTimeout(r, 1100 - (n - this._last))); this._last = Date.now(); }

  async fullRecon(d) {
    const r = { domain: d, timestamp: Date.now(), dns: null, shodan: null, censys: null, securityTrails: null, certStream: null, subdomains: [], technologies: [] };
    await Promise.allSettled([
      this._dns(d).then(x => r.dns = x),
      this._shodan(d).then(x => { if (x) r.shodan = x; }),
      this._censys(d).then(x => { if (x) r.censys = x; }),
      this._st(d).then(x => { if (x) r.securityTrails = x; }),
      this._crt(d).then(x => { if (x) r.certStream = x; }),
    ]);
    if (r.securityTrails?.subdomains) r.subdomains.push(...r.securityTrails.subdomains);
    if (r.certStream?.subdomains) r.subdomains.push(...r.certStream.subdomains);
    r.subdomains = [...new Set(r.subdomains)];
    if (r.shodan?.technologies) r.technologies.push(...r.shodan.technologies);
    r.technologies = [...new Set(r.technologies)];
    fs.writeFileSync(path.join(this.cfg.outputDir, `${d.replace(/[^a-z0-9.-]/g, '_')}.json`), JSON.stringify(r, null, 2));
    return r;
  }

  async _dns(d) {
    const r = { a: [], ns: [], whois: null };
    try { r.a = execSync(`dig +short A ${d} 2>/dev/null`, { timeout: 10000 }).toString().trim().split('\n').filter(Boolean); } catch {}
    try { r.ns = execSync(`dig +short NS ${d} 2>/dev/null`, { timeout: 10000 }).toString().trim().split('\n').filter(Boolean); } catch {}
    try { const w = execSync(`whois ${d} 2>/dev/null`, { timeout: 15000 }).toString(); r.whois = { registrar: w.match(/Registrar:\s*(.+)/i)?.[1] || w.match(/registrar:\s*(.+)/i)?.[1], creation: w.match(/Creation Date:\s*(.+)/i)?.[1] || w.match(/created:\s*(.+)/i)?.[1] }; } catch {}
    return r;
  }

  async _shodan(d) {
    if (!this.cfg.shodanKey) return null;
    await this._th();
    const { data } = await axios.get(`https://api.shodan.io/shodan/host/search?key=${this.cfg.shodanKey}&query=hostname:${d}`, { timeout: 15000 });
    if (!data?.matches) return null;
    return { total: data.total, ports: [...new Set(data.matches.map(m => m.port))].slice(0, 50), technologies: [...new Set(data.matches.flatMap(m => m.product ? [m.product] : []))].slice(0, 30) };
  }

  async _censys(d) {
    if (!this.cfg.censysId || !this.cfg.censysSecret) return null;
    await this._th();
    const a = Buffer.from(`${this.cfg.censysId}:${this.cfg.censysSecret}`).toString('base64');
    const { data } = await axios.post('https://search.censys.io/api/v2/hosts/search', { q: `dns.names: ${d}`, per_page: 50 }, { headers: { Authorization: `Basic ${a}`, 'Content-Type': 'application/json' }, timeout: 15000 });
    if (!data?.result?.hits?.length) return null;
    return { hosts: data.result.hits.length, services: [...new Set(data.result.hits.flatMap(h => h.services?.map(s => s.port) || []))].slice(0, 50) };
  }

  async _st(d) {
    if (!this.cfg.securityTrailsKey) return null;
    await this._th();
    try { const { data } = await axios.get(`https://api.securitytrails.com/v1/domain/${d}/subdomains`, { headers: { APIKEY: this.cfg.securityTrailsKey }, timeout: 15000 }); return data?.subdomains ? { subdomains: data.subdomains.map(s => `${s}.${d}`).slice(0, 200) } : null; } catch { return null; }
  }

  async _crt(d) {
    await this._th();
    const { data } = await axios.get(`https://crt.sh/?q=%25.${d}&output=json`, { timeout: 15000 });
    if (!Array.isArray(data)) return null;
    return { subdomains: [...new Set(data.map(e => e.name_value).filter(Boolean).flatMap(v => v.split('\n')).filter(n => n.endsWith(d)))].slice(0, 200) };
  }

  async enumerateSubdomains(d) {
    const r = new Set();
    await Promise.allSettled([this._crt(d).then(x => x?.subdomains?.forEach(s => r.add(s))), this._st(d).then(x => x?.subdomains?.forEach(s => r.add(s)))]);
    for (const s of ['www', 'mail', 'admin', 'api', 'dev', 'test', 'blog', 'shop', 'app', 'cdn', 'docs', 'vpn', 'jenkins', 'gitlab']) { try { execSync(`dig +short ${s}.${d} 2>/dev/null`, { timeout: 3000 }); r.add(`${s}.${d}`); } catch {} }
    return [...r].sort();
  }
}
module.exports = PassiveRecon;

